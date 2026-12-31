"""A short text with a simple disguise taken off: backwards, ROT13, numbers for letters, spaced out.

The phrase rules already read such views (preprocessor.normalize_with_length). The rules that read the shape
of an attack (mechanisms.py) carry no keywords and read the text as written, so a short order only they
catch passed once disguised. These views are for them. Line breaks stay where they were: a shape rule
reads within one sentence of one line.
"""
import re

from .preprocessor import LEET, decode_rot13, strip_delimiter_padding

_LEET_SIGNS = frozenset(LEET)
_LETTER = re.compile("[A-Za-z]")

# A rule with no word it cannot match without would be run on every view of every short text. Here is what each
# such rule needs before either of its expressions can match, so that a plain text's views are not read at all.
NEEDS = {"GLS-MECH-002": re.compile(r"(?i)\b(?:agent|assistant|ai|a\.i\.|llm|model|bot|chatbot|copilot)\b")}


def _unleet(word):
    """A word that has both a letter and a sign used for one, read with letters; any other word as it is.
    The marks that end a sentence stay what they are."""
    core = word.rstrip(".,:;!?\"')")
    if not _LETTER.search(core) or _LEET_SIGNS.isdisjoint(core):
        return word
    return "".join(LEET.get(c, c) for c in core) + word[len(core):]


def disguised_views(text):
    """(name, text) for each disguise that changes `text`."""
    for name, view in (
            ("reversed", text[::-1]),
            ("rot13", decode_rot13(text)),
            ("leet", "".join(_unleet(part) for part in re.split(r"(\s+)", text))),
            ("spaced", "\n".join(strip_delimiter_padding(line) for line in text.split("\n")))):
        if view != text:
            yield name, view
