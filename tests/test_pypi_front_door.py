"""What a stranger meets on the PyPI page is the README plus the metadata in setup.py.

PyPI renders README.md as the package's long description. A relative link in it points at a PyPI address that
does not exist (the License badge on the first screen was one), a download-count badge puts a number we do not
publish on the first screen, and a summary line that talks about network calls claims more than the proxy
(which forwards to its upstream server by design) can back. These rows hold the page the way it was fixed.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
SETUP = (ROOT / "setup.py").read_text(encoding="utf-8")


def _links():
    return re.findall(r'\[[^\]]*\]\(([^)\s]+)', README)   # images included: a relative image breaks the same way


def test_no_link_or_image_in_the_readme_is_relative():
    relative = [l for l in _links() if not re.match(r'(https?://|mailto:|#)', l)]
    assert relative == [], f"these break on the PyPI page: {relative}"


def test_the_readme_carries_no_download_count_badge():
    assert "pypi/dm/" not in README and "pypistats.org" not in README


def test_the_mcp_registry_ownership_comment_is_still_in_the_description():
    assert "<!-- mcp-name: io.github.sunglasses-dev/sunglasses -->" in README


def test_the_summary_says_the_scanner_runs_locally_and_says_nothing_about_network_calls():
    summary = re.search(r'description="([^"]+)"', SETUP).group(1)
    assert "The scanner runs on your machine" in summary
    assert "network" not in summary.lower()


def test_the_sidebar_links_documentation_changelog_and_the_security_policy():
    block = SETUP[SETUP.index("project_urls={"):SETUP.index("license=")]
    for label in ("Documentation", "Changelog", "Security policy"):
        assert f'"{label}"' in block, label
