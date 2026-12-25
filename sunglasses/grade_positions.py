"""Where a field stands in a settings file: the line of the field itself, never the line of some other place that holds the same text.

The list of what starts a run shows the line of the field that starts it. A command written twice in a file (an environment value, a description, another
server's arguments, an earlier hook) is one text in several places, so the line cannot be found by looking the text up. The two readers here give the document
back as the plain reader gives it, with each string carrying the line it was written on (`LStr.line`) and each object the line of each of its keys
(`LDict.key_lines`). A place that cannot be told is line 0, which the report prints as a line that is not known; it is never another field's line.

JSON (with comments and trailing commas)   read again by this module's own walk over the text, and held to the plain reader's answer: when the two differ in
                                           any way the document comes back without lines.
TOML                                       read by the plain reader; the text is walked once for the place of each key (a header, a dotted key, an inline table, an
                                           array of tables) and a string takes a line only when the text written there reads back as exactly that string.
"""
from __future__ import annotations

import bisect
import json
import re
from json.decoder import JSONDecoder, scanstring

from . import grade_readers as _readers


class LStr(str):
    """A string with the line it was written on (0: not known)."""
    line = 0


class LDict(dict):
    """An object with the line of each key (`key_lines`)."""
    key_lines: dict


def plain(value):
    """The same value with plain strings, objects and lists."""
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    if isinstance(value, str):
        return str(value)
    return value


def _line_starts(text):
    return [0] + [m.end() for m in re.finditer("\n", text)]


# --- JSON ---------------------------------------------------------------------------------------------------------------------------------------

_DECODER = JSONDecoder()


def _json_tree(text):
    """The document of a JSON text with comments and trailing commas, as a tree of LStr and LDict, read without recursion so a deep document costs a list, not a stack."""
    starts = _line_starts(text)
    n = len(text)

    def line_at(pos):
        return bisect.bisect_right(starts, pos)

    def skip(i):
        while i < n:
            c = text[i]
            if c in " \t\r\n":
                i += 1
            elif text.startswith("//", i):
                j = text.find("\n", i)
                i = n if j < 0 else j
            elif text.startswith("/*", i):
                j = text.find("*/", i + 2)
                i = n if j < 0 else j + 2
            else:
                break
        return i

    def string(i):
        got, end = scanstring(text, i + 1, True)
        s = LStr(got)
        s.line = line_at(i)
        return s, end

    def key(i):
        """(the key, the place after its colon) of the member that starts at i."""
        if i >= n or text[i] != '"':
            raise ValueError("a key")
        k, i = string(i)
        i = skip(i)
        if i >= n or text[i] != ":":
            raise ValueError("a colon")
        return k, i + 1

    i = skip(len(text) - len(text.lstrip("\ufeff")))
    stack = []                                # [container, the key waiting for its value]
    value, have = None, False
    while True:
        if not have:
            i = skip(i)
            if i >= n:
                raise ValueError("end of text")
            c = text[i]
            if c == '"':
                value, i = string(i)
                have = True
            elif c == "{":
                d = LDict()
                d.key_lines = {}
                i = skip(i + 1)
                if i < n and text[i] == "}":
                    value, i, have = d, i + 1, True
                else:
                    k, i = key(i)
                    stack.append([d, k])
            elif c == "[":
                i = skip(i + 1)
                if i < n and text[i] == "]":
                    value, i, have = [], i + 1, True
                else:
                    stack.append([[], None])
            else:
                value, i = _DECODER.raw_decode(text, i)
                have = True
            continue
        if not stack:
            break
        container, pending = stack[-1]
        if isinstance(container, dict):
            container[str(pending)] = value
            container.key_lines[str(pending)] = pending.line
            close = "}"
        else:
            container.append(value)
            close = "]"
        have = False
        i = skip(i)
        if i < n and text[i] == ",":
            i = skip(i + 1)
        elif not (i < n and text[i] == close):
            raise ValueError("a comma")
        if i < n and text[i] == close:
            value, i, have = container, i + 1, True
            stack.pop()
        elif close == "}":
            stack[-1][1], i = key(i)
    if skip(i) != n:
        raise ValueError("text after the value")
    return value


def read_json(text):
    """The document of a JSON text (comments and trailing commas read), strings and objects carrying their lines; the plain document, without lines, when this
    module's reading and the plain reader's differ in any way; None when it is not JSON."""
    base = _readers.loads_json(text)
    if base is None or not isinstance(text, str):
        return base
    try:
        tree = _json_tree(text)
        if json.dumps(plain(tree), sort_keys=True, ensure_ascii=True) == json.dumps(base, sort_keys=True, ensure_ascii=True):
            return tree
    except (ValueError, RecursionError):
        pass
    return base


# --- TOML ---------------------------------------------------------------------------------------------------------------------------------------

_BARE = re.compile(r"[A-Za-z0-9_-]+")
_ESCAPES = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}


def _decode_at(text, i):
    """(the string written at text[i], the index after it) for a TOML string of any of its four kinds, or None when it cannot be read as one."""
    n = len(text)
    if i >= n:
        return None
    c = text[i]
    if c not in "\"'":
        return None
    triple = text.startswith(c * 3, i)
    q = c * 3 if triple else c
    j = i + len(q)
    out = []
    if triple and j < n and text[j] == "\n":
        j += 1
    elif triple and text.startswith("\r\n", j):
        j += 2
    while j < n:
        if text.startswith(q, j):
            if not triple:
                return "".join(out), j + 1
            run = 0
            while j + run < n and text[j + run] == c:
                run += 1
            if run > 5:
                return None
            out.append(c * (run - 3))                      # up to two more quotes of the same kind belong to the string
            return "".join(out), j + run
        ch = text[j]
        if c == "'" or ch != "\\":
            if ch == "\n" and not triple:
                return None
            out.append(ch)
            j += 1
            continue
        e = text[j + 1:j + 2]
        if e in _ESCAPES:
            out.append(_ESCAPES[e])
            j += 2
        elif e in ("u", "U"):
            width = 4 if e == "u" else 8
            hexa = text[j + 2:j + 2 + width]
            try:
                out.append(chr(int(hexa, 16)))
            except ValueError:
                return None
            j += 2 + width
        elif triple and e in ("\n", "\r", " ", "\t"):                 # a line-ending backslash: the white space after it is dropped
            k = j + 1
            while k < n and text[k] in " \t\r\n":
                k += 1
            j = k
        else:
            return None
    return None


def _toml_places(text):
    """{(table path, key): (key line, value line, first element line, kind)} for each key statement of the text, or None when the walk meets what it does not
    understand. A table path holds the keys of the headers and, for an array of tables, the number of the element."""
    n = len(text)
    starts = _line_starts(text)

    def line_at(pos):
        return bisect.bisect_right(starts, pos)

    def skip_space(i):
        while i < n and text[i] in " \t":
            i += 1
        return i

    def skip_blank(i):
        while i < n:
            if text[i] in " \t\r\n":
                i += 1
            elif text[i] == "#":
                j = text.find("\n", i)
                i = n if j < 0 else j
            else:
                break
        return i

    def key_part(i):
        if i < n and text[i] in "\"'":
            got = _decode_at(text, i)
            if got is None or text.startswith(text[i] * 3, i):
                raise ValueError("a key")
            return got
        m = _BARE.match(text, i)
        if not m:
            raise ValueError("a key")
        return m.group(0), m.end()

    def key_path(i):
        parts = []
        while True:
            i = skip_space(i)
            part, i = key_part(i)
            parts.append(part)
            i = skip_space(i)
            if i < n and text[i] == ".":
                i += 1
                continue
            return parts, i

    def skip_value(i):
        """The index after the value that starts at i."""
        if i >= n:
            raise ValueError("a value")
        c = text[i]
        if c in "\"'":
            got = _decode_at(text, i)
            if got is None:
                raise ValueError("a string")
            return got[1]
        if c in "[{":
            depth = 0
            while i < n:
                ch = text[i]
                if ch in "\"'":
                    got = _decode_at(text, i)
                    if got is None:
                        raise ValueError("a string")
                    i = got[1]
                    continue
                if ch == "#":
                    j = text.find("\n", i)
                    i = n if j < 0 else j
                    continue
                if ch in "[{":
                    depth += 1
                elif ch in "]}":
                    depth -= 1
                    if depth == 0:
                        return i + 1
                i += 1
            raise ValueError("an unclosed value")
        j = i
        while j < n and text[j] not in "\r\n#":
            j += 1
        return j

    def classify(j, end):
        """(the place of the first element when it is a string, -1 when it is not, 0 for no array; the kind of the value)."""
        if text[j] == "[":
            k = skip_blank(j + 1)
            return (k if k < end and text[k] in "\"'" else -1), "array"
        return 0, "value"

    places, aot = {}, {}

    def register(i, path):
        """The keys of the inline tables inside the value that starts at i, and of the inline tables in its arrays, each with the line of its key."""
        c = text[i]
        if c == "{":
            i = skip_blank(i + 1)
            while i < n and text[i] != "}":
                at = i
                parts, j = key_path(i)
                j = skip_space(j)
                if j >= n or text[j] != "=":
                    raise ValueError("an equals sign")
                j = skip_space(j + 1)
                end = skip_value(j)
                first, kind = classify(j, end)
                places[(path + tuple(parts[:-1]), parts[-1])] = (line_at(at), j, first, kind)
                register(j, path + tuple(parts))
                i = skip_blank(end)
                if i < n and text[i] == ",":
                    i = skip_blank(i + 1)
                elif i < n and text[i] != "}":
                    raise ValueError("a comma")
        elif c == "[":
            i = skip_blank(i + 1)
            k = 0
            while i < n and text[i] != "]":
                if text[i] in "{[":
                    register(i, path + (k,))
                i = skip_blank(skip_value(i))
                k += 1
                if i < n and text[i] == ",":
                    i = skip_blank(i + 1)
                elif i < n and text[i] != "]":
                    raise ValueError("a comma")

    table = ()
    i = skip_blank(0)
    while i < n:
        if text[i] == "[":
            double = text.startswith("[[", i)
            parts, j = key_path(i + (2 if double else 1))
            j = skip_space(j)
            closer = "]]" if double else "]"
            if not text.startswith(closer, j):
                raise ValueError("a header")
            resolved = ()
            for k, part in enumerate(parts):
                resolved += (part,)
                last = k == len(parts) - 1
                if double and last:
                    aot[resolved] = aot.get(resolved, 0) + 1
                    resolved += (aot[resolved] - 1,)
                elif resolved in aot:
                    resolved += (aot[resolved] - 1,)
            table = resolved
            i = j + len(closer)
        else:
            parts, j = key_path(i)
            j = skip_space(j)
            if j >= n or text[j] != "=":
                raise ValueError("an equals sign")
            j = skip_space(j + 1)
            end = skip_value(j)
            first, kind = classify(j, end)
            places[(table + tuple(parts[:-1]), parts[-1])] = (line_at(i), j, first, kind)
            register(j, table + tuple(parts))
            i = end
        i = skip_space(i)
        if i < n and text[i] == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j
        if i < n and text[i] not in "\r\n":
            raise ValueError("the end of the line")
        i = skip_blank(i)
    return places


def _attach(text, data, places, path=(), starts=None):
    starts = _line_starts(text) if starts is None else starts          # one table of line starts for the whole walk

    def leaf(value, line):
        s = LStr(value)
        s.line = line
        return s

    def string_line(value, place):
        if place is None:
            return 0
        got = _decode_at(text, place[1])
        return bisect.bisect_right(starts, place[1]) if got is not None and got[0] == value else 0

    out = LDict()
    out.key_lines = {}
    for key, value in data.items():
        place = places.get((path, key))
        out.key_lines[key] = place[0] if place else 0
        if isinstance(value, str):
            out[key] = leaf(value, string_line(value, place))
        elif isinstance(value, dict):
            out[key] = _attach(text, value, places, path + (key,), starts)
        elif isinstance(value, list):
            items = [_attach(text, x, places, path + (key, k), starts) if isinstance(x, dict) else (leaf(x, 0) if isinstance(x, str) else x) for k, x in enumerate(value)]
            if items and isinstance(value[0], str) and place and place[3] == "array" and place[2] > 0:
                got = _decode_at(text, place[2])
                if got is not None and got[0] == value[0]:
                    items[0].line = bisect.bisect_right(starts, place[2])
            out[key] = items
        else:
            out[key] = value
    return out


def read_toml(text):
    """The dict of a TOML text with the line of each string that can be told, the plain dict when the walk of the text does not follow the reader, None when it
    is not TOML."""
    base = _readers.loads_toml(text)
    if not isinstance(base, dict) or not isinstance(text, str):
        return base
    try:
        text = text.lstrip("\ufeff")
        places = _toml_places(text)
        tree = _attach(text, base, places)
        if json.dumps(plain(tree), sort_keys=True, default=str) == json.dumps(base, sort_keys=True, default=str):
            return tree
    except (ValueError, RecursionError, IndexError):
        pass
    return base


def read_settings(rel, text):
    """The document of a settings or tool-server file by its name, as `grade_fields.read_settings` reads it, carrying the lines where they can be told."""
    low = rel.lower()
    if low.endswith((".json", ".jsonc", ".code-workspace")):
        return read_json(text)
    if low.endswith(".toml"):
        return read_toml(text)
    return None


def line_of(value):
    """The line a string was written on, 0 when it is not known (a plain string, or a place the reader could not tell)."""
    return value.line if isinstance(value, LStr) else 0
