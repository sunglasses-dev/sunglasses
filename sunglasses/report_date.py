"""The one sentence that says when a grade was made, in plain words, for the four cases a grade can be in.

The grade's own text, the badge, the paid page, the signed document and `verify` all print or check this sentence, so a typed date or a saved
scan is never described as a scan made on that day. It reads three plain values and nothing else: no file, no clock, no state.
"""


def statement(date: str, by_hand: bool, saved: bool) -> str:
    """The sentence for a grade made on `date`. `by_hand` is True when the date was typed; `saved` is True when the grade was made from a
    scan document saved earlier instead of a scan made now."""
    if not by_hand and not saved:
        return f"Result of an automated scan on {date} UTC."
    text = f"Graded on {date}"
    if by_hand:
        text += " (date entered by hand)"
    text += ", " if by_hand and saved else " "
    if saved:
        text += "from a saved scan; when the scan ran is not known"
    return text.rstrip() + "."


def statement_for(doc: dict) -> str:
    """The same sentence, read from a grade document's own members (`date`, `date_given_by_hand`, `rule_set_flags.from_scan`)."""
    flags = doc.get("rule_set_flags")
    saved = isinstance(flags, dict) and flags.get("from_scan") is True
    return statement(doc.get("date"), doc.get("date_given_by_hand") is True, saved)
