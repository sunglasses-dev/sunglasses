"""One rule for every place that names a line: a line is what a newline reader shows (an editor, a code host, an agent's own file reader).

The checks read a text with every line end that str.splitlines knows, so a sentence parted by another sign is still read as two. The number they
give counts those signs too, and a file that holds them can make that number point at a line nobody meant. The number that is SAID is turned back
into the reader's count here, and the file is said to hold such signs. Nothing here changes what is found."""
import os
import re

# the same signs in bytes, so a file without any is passed over without being decoded
_OTHER_BYTES = re.compile(rb"\r(?!\n)|[\x0b\x0c\x1c\x1d\x1e]|\xc2\x85|\xe2\x80[\xa8\xa9]")

# a carriage return that no newline follows, and the other signs str.splitlines parts a line at
_OTHER_BREAK = re.compile("\r(?!\n)|[\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")


def other_signs(text):
    """How many line-break signs other than the newline (and the carriage return before one) the text holds."""
    return sum(1 for _ in _OTHER_BREAK.finditer(text))


# the two ways the readings part a text into lines: at every sign str.splitlines knows (the instruction checks, a Makefile), or at a newline
# and a carriage return alone (the code check)
EVERY_SIGN = re.compile("\r\n|[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")
NEWLINE_OR_RETURN = re.compile("\r\n|\r|\n")


def _starts(text, ends):
    """For each line of `text` as `ends` parts it, in order: the number a newline reader gives the line it stands on."""
    starts, line = [1], 1
    for found in ends.finditer(text):
        line += found.group().endswith("\n")
        starts.append(line)
    return starts


def reader_number(text, ends=EVERY_SIGN):
    """A function from a line number as `ends` counts them to the reader's number. A number past the end is the last line."""
    if not _OTHER_BREAK.search(text):
        return lambda n: n
    starts = _starts(text, ends)
    return lambda n: starts[min(max(n, 1), len(starts)) - 1]


def as_a_reader_counts(text, lines, ends=EVERY_SIGN):
    """`lines`, numbers as `ends` counts the lines of `text`, as a newline reader counts them: in order, each once."""
    if not lines or not _OTHER_BREAK.search(text):
        return list(lines)
    said_as = reader_number(text, ends)
    return sorted({said_as(n) for n in lines})


def numbered(text):
    """(reader's number, line) for every line str.splitlines gives."""
    return list(zip(_starts(text, EVERY_SIGN), text.splitlines()))


def signs_in_bytes(data):
    """How many of those signs the bytes of a file hold; a file with none is not decoded."""
    return other_signs(data.decode("utf-8", errors="replace")) if _OTHER_BYTES.search(data) else 0


# ---------------------------------------------------------------- what is read: a line ends where the file's own language ends it

# The grade reads a folder as it always did. Where a file holds one of the ends below, it reads the folder a second time with those files parted as
# their own language parts them, and adds what only that reading finds (grade_inputs.stage_files). Nothing the first reading says is lost, so the
# second needs no reader of its own to tell a string from code.

# ECMA-262 ends a line at U+2028 and U+2029, and TypeScript does the same. JavaScript also stands inside a shell line, a package script and a
# setting, so the second reading takes them for line ends in every file except Python source, where they end none.
_SIGNS = (b"\xe2\x80\xa8", b"\xe2\x80\xa9")
_WIDE = ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"))
# the shell ends a line at a newline alone: a carriage return before anything else is a character of the word it stands in
_LONE_RETURN = re.compile(rb"\r(?!\n)")
# the same two, written into a string of a settings file as escapes
_ESCAPED_RETURN = re.compile(rb"(?<!\\)((?:\\\\)*)\\(?:r|u000[dD])(?!\\n|\\u000[aA])")
_ESCAPED_SIGN = re.compile(rb"(?<!\\)((?:\\\\)*)\\(?:u|U0000)202[89]")
_MAKEFILES = ("makefile", "gnumakefile")
_PROSE = (".md", ".mdc", ".markdown", ".yml", ".yaml", ".html", ".htm")         # a lone return ends a line in these

# which of the two readings is running, and whether the first met a file the second would part otherwise
READING = {"language": False, "differs": False}


def python_lines(text):
    """Python source with each of its line ends as a newline, for a reading that looks for what stands at the start of a line. Not for numbering."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _language(name, data):
    from .grade_code import language_of
    return language_of(name, data[:400].decode("utf-8", errors="replace"))


def _wide_signs_as_returns(data, codec):
    """A UTF-16 or UTF-32 file with the two signs written as returns, in its own encoding; as it is where it holds none or does not decode."""
    try:
        text = data.decode(codec)
    except UnicodeError:
        return data
    if "\u2028" not in text and "\u2029" not in text:
        return data
    return text.replace("\u2028", "\r").replace("\u2029", "\r").encode(codec)


def as_parted_by_the_language(name, data):
    """The bytes of a file with its lines parted as the programs that run it part them; most files come back as they are. U+2028 and U+2029 become
    returns, which every reader here parts at and no line number counts; a lone return that a shell would read as a letter becomes one. The
    second covers shell files, Makefiles, files whose language their name does not say, and a return written into a string of a settings file."""
    name = os.fspath(name)
    base = os.path.basename(name).lower()
    for mark, codec in _WIDE:
        if data.startswith(mark):
            return _wide_signs_as_returns(data, codec)
    if b"\x00" in data:          # not text: a picture or a font
        return data
    if base.endswith((".json", ".toml")):
        if b"\\" in data:
            data = _ESCAPED_SIGN.sub(rb"\1\\r", _ESCAPED_RETURN.sub(rb"\1_", data))
        for sign in _SIGNS:
            data = data.replace(sign, b"\\r")          # an escape: a bare return may not stand in a string of these
        return data
    ends, returned = any(sign in data for sign in _SIGNS), bool(_LONE_RETURN.search(data))
    if not ends and not returned:
        return data
    language = _language(name, data)
    if language == "py":
        return data
    if returned and (language == "sh" or base in _MAKEFILES or base.endswith(".mk") or language is None and not base.endswith(_PROSE)):
        data = _LONE_RETURN.sub(b"_", data)
    for sign in _SIGNS:
        data = data.replace(sign, b"\r")
    return data


def as_the_language_reads(name, data):
    """What the readers are handed for a file: its bytes as they are, or in the second reading as its language parts them."""
    parted = as_parted_by_the_language(name, data)
    if parted == data:
        if _LONE_RETURN.search(data) and _language(name, data) == "py":          # its bytes stay: a reader of Python parts them itself
            READING["differs"] = True
        return data
    READING["differs"] = True
    return parted if READING["language"] else data


def said(count, part=False):
    """The one sentence for a file that holds `count` of those signs; `part`: only a part of the file was read, and the count is of that part."""
    return ("%s holds %d line-break sign%s other than the newline. Line numbers here count newlines, as git does."
            % ("The part of this file that was read" if part else "This file", count, "" if count == 1 else "s"))
