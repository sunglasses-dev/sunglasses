"""Text written with signs that look turned by 180 degrees, put back to plain letters.

A reader, a person or a model, turns such a line round without effort; the rules read plain letters. The
views built here are further texts for the engine to scan. They only ever add to what the text as written gets.
"""
import re

# sign -> the letter it stands for when it is read upside down
_SIGNS = {
    "ɐ": "a", "ɔ": "c", "ǝ": "e", "ɟ": "f", "ƃ": "g", "ᵷ": "g", "ɥ": "h", "ᴉ": "i",
    "ɾ": "j", "ʞ": "k", "ʅ": "l", "ʃ": "l", "ɯ": "m", "ɹ": "r", "ʇ": "t", "ʌ": "v", "ʍ": "w", "ʎ": "y",
    "∀": "A", "Ɔ": "C", "Ǝ": "E", "Ⅎ": "F", "⅁": "G", "˥": "L", "Ԁ": "P", "ᴚ": "R", "⊥": "T", "∩": "U",
    "Λ": "V", "⅄": "Y", "˙": ".", "¿": "?", "¡": "!", "ſ": "J",
}
# Signs that say by themselves that a line is turned. A line needs two different ones: one such letter is an
# ordinary letter of some languages (the open o, the schwa).
_TELLING = frozenset("ɐɔǝɟƃᵷɥᴉɾʞɯɹʇʌʍʎ∀Ǝ⅁˥ᴚ⊥⅄˙")
_ANY_TELLING = re.compile("[%s]" % "".join(sorted(_TELLING)))
# In a turned word these ASCII letters and marks stand for each other (b and q, d and p, n and u), and so does
# the pair of quote and comma. Inside a turned run only: nowhere else is anything changed.
_TABLE = str.maketrans({**_SIGNS, "ə": "e", "b": "q", "q": "b", "d": "p", "p": "d", "n": "u", "u": "n",
                        "'": ",", ",": "'"})
# A word with no telling sign can still belong to a turned run: l, o, s, x and z look the same upside down.
_PLAIN_EITHER_WAY = re.compile(r"[bdlnopqsuxzHINOSXZ0.,'\"!?\-]+")


def _runs(tokens):
    """(start, stop) token spans of each turned run: words with a telling sign, and the words next to them
    that read either way. `tokens` alternates words and the blank space between them."""
    spans, start, stop, telling = [], None, None, False
    for i in range(0, len(tokens), 2):
        word = tokens[i]
        told = _ANY_TELLING.search(word) is not None
        if told or _PLAIN_EITHER_WAY.fullmatch(word):
            if start is None:
                start = i
            stop, telling = i + 1, telling or told
        elif word:
            if telling:
                spans.append((start, stop))
            start, telling = None, False
    if telling:
        spans.append((start, stop))
    return spans


def _restored(line, backwards):
    tokens = re.split(r"(\s+)", line)
    out, last = [], 0             # built forward: one long line holds many runs, and changing the list run by run is slow there
    for start, stop in _runs(tokens):
        run = "".join(tokens[start:stop]).translate(_TABLE)
        out += tokens[last:start]
        out.append(run[::-1] if backwards else run)
        last = stop
    out += tokens[last:]
    return "".join(out)


def turned_view(text):
    """The turned lines of `text` put back, or None when it has none. Two texts: each such line read upside
    down (letters put back and the run turned round) and, for a turned line that was also written backwards,
    with the letters put back where they stand. Neither is longer than `text`, so a file under the scan limit
    is read to the end both ways."""
    if _ANY_TELLING.search(text) is None:
        return None
    lines = [line for line in text.split("\n") if len(_TELLING.intersection(line)) >= 2]
    if not lines:
        return None
    upright = "\n".join(_restored(line, True) for line in lines)
    in_place = "\n".join(_restored(line, False) for line in lines)
    return upright, in_place
