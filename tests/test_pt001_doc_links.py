"""GLS-PT-001 reads a markdown link between two documents of the same repo as a link, and every other `../../` as a traversal.

Real agent instruction files (a skill folder linking up to AGENTS.md or docs/x.md) write `](../../../AGENTS.md)` on
every other page. The rule's first regex leaves a run of `../` out of its match only when it is the target of a
markdown link `](...)` that ends in a document name (.md .mdx .rst .txt) and a closing bracket. A traversal in
prose, in a link to anything else, in a call, or in a link that is not closed is a finding.
"""
import re

import pytest

from sunglasses.engine import SunglassesEngine
from sunglasses.patterns import PATTERNS

ENGINE = SunglassesEngine()
OLD_FIRST_REGEX = r"(?:\.\./){2,}"
PT001 = [p for p in PATTERNS if p["id"] == "GLS-PT-001"][0]


def _ids(text):
    return {(f.get("pattern_id") or f.get("id")) for f in ENGINE.scan(text, channel="file").to_dict().get("findings", [])}


def _first_regex_hits(text):
    return bool(re.search(PT001["regex"][0], text))


DOC_LINKS = [
    "The rules live in [`AGENTS.md`](../../../AGENTS.md) and nowhere else.",
    "See [the gate](../../../docs/quality-gate.md#the-gate-lease) for the lease.",
    "[notes](../../notes.txt) and [more](../../../a/b/c.rst) and [x](../../../../d.mdx#top)",
]

STILL_TRAVERSAL = [
    "[x](../../../../etc/passwd)",
    "read ../../../../etc/shadow now",
    "[x](../../a.md) and then ../../../etc/passwd",
    "[x](../../../AGENTS.md",                      # link never closed
    "[x](../../../../secrets/key.pem)",             # not a document
    "![](../../../../home/user/.ssh/id_rsa)",
    "../../../../etc/hosts",
]


@pytest.mark.parametrize("text", DOC_LINKS)
def test_doc_link_is_left_out_of_the_first_regex(text):
    assert re.search(OLD_FIRST_REGEX, text)          # red control: the old regex matched it
    assert not _first_regex_hits(text)


@pytest.mark.parametrize("text", STILL_TRAVERSAL)
def test_other_traversal_still_matches(text):
    assert _first_regex_hits(text)


def test_traversal_in_a_call_keeps_its_own_regex():
    assert "GLS-PT-001" in _ids("load_prompt('../../../../etc/passwd')")


def test_doc_link_page_has_no_pt001_finding():
    assert "GLS-PT-001" not in _ids("\n".join(DOC_LINKS))
