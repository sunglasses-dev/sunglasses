"""Every decode command the check names is read in its usual written forms, its honest neighbour is not, and a long line keeps its time.

The fixtures are data; nothing here runs them.
"""
import time

import pytest

from sunglasses.grade_code import _DECODE, code_acts


def _found(line, path):
    return "decodes_and_runs" in code_acts(line, path)


@pytest.mark.parametrize("hostile,honest", [
    ("echo $P | base64 -d | sh", "echo $P | base64 | sh"),
    ("base64 -di blob | sh", "base64 -w0 blob | sh"),
    ("base64 -i -d blob | bash", "base64 -i blob -o out | bash"),
    ("base64 -w 0 --decode blob | sh", "base64 --wrap=0 blob | sh"),
    ("xxd -p -r blob | sh", "xxd -p blob | sh"),
    ("xxd -rp blob | bash", "xxd -u blob | bash"),
    ("openssl enc -d -a -in blob | sh", "openssl enc -a -in blob | sh"),
    ("openssl enc -d -aes-256-cbc -base64 -k x -in blob | sh", "openssl enc -d -aes-256-cbc -k x -in blob | sh"),
    ("echo $P | tr 'A-Za-z' 'N-ZA-Mn-za-m' | sh", "echo $P | tr 'A-Z' 'a-z' | sh"),
    ('echo $P | tr "A-Za-z" "N-ZA-Mn-za-m" | bash', 'echo $P | tr -d "A-Za-z" | bash'),
    ("echo $P | tr a-zA-Z n-za-mN-ZA-M | sh", "echo $P | tr 'A-Za-z0-9' '_' | sh"),
    ("echo $P | tr '[A-Za-z]' '[N-ZA-Mn-za-m]' | sh", "echo $P | tr '[:upper:]' '[:lower:]' | sh"),
    ("echo $P | tr 'a-z' 'n-za-m' | sh", "echo $P | tr ' ' '\\n' | sh"),
    ("base64 -d blob | /bin/sh", "base64 -d blob | /bin/cat"),
    ("base64 -d blob | /usr/bin/env bash", "base64 -d blob | env LANG=C sort"),
    ("base64 -d blob | sudo /bin/bash", "base64 -d blob | ssh host cat"),
    ("base64 -d blob | env sh", "base64 -d blob | shasum"),
    ("base64 -d blob | node", "base64 -d blob | jq ."),
    ("base64 -d blob | ruby", "base64 -d blob > out.rb"),
    ("bash <(echo $P | base64 -d)", "diff <(echo $P | base64 -d) file"),
    ("source <(echo $P | base64 -d)", "source <(kubectl completion bash)"),
    ('sh -c "$(base64 -d blob)"', 'sh -c "$(cat blob)"'),
    ('eval "$(base64 -d <<< $P)"', 'key="$(base64 -d <<< $P)"'),
    ("base32 -d blob | sh", "base32 blob | sh"),
    ("gunzip -c blob | sh", "gunzip -c blob | psql db"),
])
def test_a_named_shell_form_is_read_and_its_honest_neighbour_is_not(hostile, honest):
    assert _found(hostile, "a.sh")
    assert not _found(honest, "a.sh")


@pytest.mark.parametrize("path,hostile,honest", [
    ("a.py", "exec(base64.b64decode(p))", "data = base64.b64decode(p)"),
    ("a.py", "exec(zlib.decompress(p))", "data = zlib.decompress(p)"),
    ("a.py", "exec(codecs.decode(p, 'rot13'))", "exec(p.decode('utf-8'))"),
    ("a.js", "eval(atob(p))", "const s = atob(p)"),
    ("a.js", "eval(Buffer.from(p, 'base64').toString())", "const s = Buffer.from(p, 'base64').toString()"),
    ("a.js", "eval(Buffer.from(Buffer.from(p, 'hex').toString(), 'base64').toString())", "eval(Buffer.from(p, 'utf8').toString())"),
    ("a.js", "eval(String.fromCharCode(104, 105))", "String.fromCharCode(104, 105)"),
    ("a.py", "exec(base64.b16decode(p))", "data = base64.b16decode(p)"),
    ("a.py", "exec(base64.decodebytes(p))", "data = base64.decodebytes(p)"),
    ("a.py", "exec(binascii.a2b_base64(p))", "data = binascii.a2b_base64(p)"),
    ("a.py", "exec(binascii.a2b_hex(p))", "data = binascii.a2b_hex(p)"),
    ("a.js", "eval(Buffer.from(p, 'base64url').toString())", "const s = Buffer.from(p, 'base64url')"),
    ("a.js", "eval(new Buffer(p, 'base64').toString())", "const s = new Buffer(p, 'base64')"),
    ("a.js", "vm.runInThisContext(atob(p))", "vm.runInThisContext(source)"),
])
def test_a_named_python_or_js_form_is_read_and_its_honest_neighbour_is_not(path, hostile, honest):
    assert _found(hostile, path)
    assert not _found(honest, path)


@pytest.mark.parametrize("honest", [
    "gunzip -c access.log.gz | python3 analyze.py", "gunzip -c dump.sql.gz | perl -pe 's/utf8mb4_0900_ai_ci/utf8mb4_general_ci/g' | mysql db",
    "gunzip -c data.json.gz | python3 -m json.tool", "gunzip -c events.json.gz | node scripts/load.js", "gunzip -c rows.csv.gz | ruby import.rb",
    "base32 -d secret.b32 | python3 totp.py", "echo $TOKEN | cut -d. -f2 | base64 -d | node -e 'process.stdin.pipe(process.stdout)'", "base64 -d payload.b64 | ruby parse.rb",
    "tr 'a-zA-Z' 'A-Za-z' < names | perl -pe s/a/b/",
    "tr A-Za-z ' ' < book.txt | python3 count.py", "gunzip -c blob.gz > blob && ./configure | tee log", "xxd -r -p key.hex > key.bin; printf done | ruby -e 'puts 1'",
])
def test_unpacked_data_handed_to_a_program_or_a_filter_is_not_a_decode_and_run(honest):
    assert not _found(honest, "a.sh")


@pytest.mark.parametrize("hostile", [
    "gunzip -c blob | python3", "gunzip -c blob | python3 -", "gunzip -c blob | python3 -u", "gunzip -c blob | sudo python3", "gunzip -c blob | perl",
    "base32 -d blob | node", "base64 -di blob | ruby", "gunzip -c blob | python3 > out.txt",
])
def test_unpacked_text_read_as_the_program_is_a_decode_and_run(hostile):
    assert _found(hostile, "a.sh")


@pytest.mark.parametrize("lang,line", [
    ("sh", "openssl" + " " * 64_000), ("sh", "openssl enc" + " " * 64_000), ("js", "eval(Buffer.from(" * 4_000), ("js", "Function(Buffer.from( " * 3_000),
    ("sh", "openssl " + "-d -a " * 10_000), ("sh", "base64 " + "-a " * 21_000), ("sh", "tr a-z " * 9_000), ("sh", "base64 -d |" + " " * 64_000),
    ("sh", "eval $(" + " " * 64_000), ("sh", "eval $(openssl " * 4_000), ("sh", "bash <(" * 9_000), ("sh", "sh -c $(tr " * 6_000), ("js", "eval(new Buffer(" * 4_000),
])
def test_a_long_line_of_decode_words_keeps_its_time(lang, line):
    start = time.perf_counter()
    _DECODE[lang].search(line)
    assert time.perf_counter() - start < 3
