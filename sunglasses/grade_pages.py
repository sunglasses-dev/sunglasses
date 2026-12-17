"""The hiding style rule, priced at most once in each section.

A style that hides a part of a page can hide a menu or an instruction, and the grade cannot tell which: that takes a reader that follows the
page, and a reader is not a price. So after the grade has counted every match the way the scan counts its own total (the worst severity
of the rules that fire on one match), the entries of the hiding style rule (GLS-HI-002) are cut down to one in each section the scan's rules
price: the one whose holding would take the most points off (the worst severity, or the worst less what a second rule on the same match still costs), and among equals the first by name. The others are held as review: shown, and not priced. A rename moves nothing because each section pays its own. A match that another rule also fires on keeps that rule's strongest charge whatever the style does: only the repeated charge of the style itself is taken away. Every other rule keeps its price per file.
"""
from __future__ import annotations

HIDING_RULE_ID = "GLS-HI-002"
UNPRICED_SECTION = "instructions_skills"        # the five checks grade these files, not the scan's rules; nothing here pays or is held


def keys_to_hold(seen, others, price):
    """`seen` is {(path, match): finding}, a finding carrying `id`, `severity` and `section`; `others` is {(path, match): finding} the strongest
    finding on that match that is not the hiding rule's; `price` maps a severity to its points. Returns the keys of the hiding rule's entries that
    are held: all but the one that pays, in each section the scan prices. The one that pays is the one whose holding would take the most
    points off (its own price less what the match still costs without the style), then the worst severity, then the first by name, so the
    section's price is the highest the entries allow and no name decides it."""
    paying = {}
    for key, found in seen.items():
        if found["id"] == HIDING_RULE_ID and found["section"] != UNPRICED_SECTION:
            rest = price[others[key]["severity"]] if key in others else 0
            mark = (-(price[found["severity"]] - rest), -price[found["severity"]], key[0], key[1])
            if found["section"] not in paying or mark < paying[found["section"]][0]:
                paying[found["section"]] = (mark, key)
    return [key for key, found in seen.items()
            if found["id"] == HIDING_RULE_ID and found["section"] != UNPRICED_SECTION and paying[found["section"]][1] != key]
