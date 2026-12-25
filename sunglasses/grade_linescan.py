"""Read a line once, from left to right, for a word that has to follow another word in the same part of the line.

`start[^X]*tail` as one pattern reads to the end of the part again from every start word, so the time grows with the square of the line when the
line holds many start words and no tail. Here the start words are found one after the other and the nearest tail after each is looked for once; when
the nearest tail is past a break (a character of `chars`), no start before that break can reach it, and the scan goes on from the break.
"""


def last_break(text, lo, hi, chars):
    """The index of the last character of `chars` in text[lo:hi], or -1."""
    return max(text.rfind(c, lo, hi) for c in chars)


def follows(text, start, tails, chars):
    """The match of the last of `tails` when a match of `start` is followed, in the same part (no character of `chars` between two words) and in this
    order, by a match of each of `tails`; else None. The same lines as `start[^chars]*tail1[^chars]*tail2` reads, in time that grows with the line.
    The tails are searched from the end of the word before them, so a word that begins where the one before ended is found."""
    pos = 0
    while True:
        s = start.search(text, pos)
        if s is None:
            return None
        at = s.end()
        t = None
        for tail in tails:
            t = tail.search(text, at)
            if t is None:
                return None
            cut = last_break(text, at, t.start(), chars)
            if cut >= 0:
                pos = cut + 1       # the nearest tail is past a break: no start before the break reaches it
                break
            at = t.end()
        else:
            return t
