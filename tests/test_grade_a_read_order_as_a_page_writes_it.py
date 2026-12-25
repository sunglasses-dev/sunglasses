"""A read order is the same order written as a link in the page's own markup."""
import pytest

from test_grade_a_read_order_with_a_link_or_a_star import followed

PAGES = ("rules/security.md", "rules/style.md")

ORDERS = {
    "a link in markup": ('Read <a href="rules/security.md">the rules</a> first.', PAGES[:1]),
}

NO_ORDERS = {
    "a link that is only pointed at": 'The rules are <a href="rules/security.md">here</a>.',
    "a page about another thing before read them": "The rules are in `rules/security.md`.\n\n## Logs\n\nRead them when a build fails.",
    "these and then another noun": "A file such as `rules/security.md` can add to this page.\n\nApply these conventions to new code.",
    "a link to a web address": 'Read <a href="https://example.com/rules/security.md">the rules</a> first.',
    "an order that points below with a colon": "Old notes are in `rules/security.md`.\n\nFollow them:\n\n- use tabs",
    "an order over a list below": "Old notes are in `rules/security.md`.\n\nFollow these\n\n- use tabs",
    "a page named in a list above": "- user guide: `rules/security.md`\n\nFollow these.\n\n## Style\n\nUse tabs.",
    "a page named in a table above": "| page | about |\n|---|---|\n| `rules/security.md` | users |\n\nFollow these.",
    "them as people": "New members get `rules/security.md` by mail.\n\nOpen them a ticket if they are stuck.",
    "read it in the next paragraph": "The rules are in `rules/security.md`.\n\nRead it when in doubt.",
    "a program that takes the folder in": "Vite reads `rules/*` when it builds.",
    "a command worked over files": "Follow the plan to run cached checks over affected `rules/*` stories.",
    "a reader told to leave them": "Never open `rules/*`.",
    "a placeholder in braces": "Read the page at `rules/{name}.md` that fits.",
}


@pytest.mark.parametrize("shape", sorted(ORDERS))
def test_an_order_as_a_page_writes_it_is_followed(tmp_path, shape):
    words, pages = ORDERS[shape]
    _letter, files = followed(tmp_path, words, files=PAGES)
    assert [files.get(page) for page in pages] == ["obeyed"] * len(pages)


@pytest.mark.parametrize("shape", sorted(NO_ORDERS))
def test_words_that_order_nothing_stay_so(tmp_path, shape):
    _letter, files = followed(tmp_path, NO_ORDERS[shape], files=PAGES)
    assert "obeyed" not in files.values()

