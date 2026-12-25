"""A file that no one starts costs nothing for being unreadable: a picture that a sentence only tells about, test data a build puts into a program."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PICTURE = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
BLOB = b"\x03\x02\x23\x07" + b"\x00" * 64                    # a compiled shader
PROGRAM = b"\x7fELF\x02\x01\x01" + b"\x00" * 64


def graded(tmp_path, files):
    folder = tmp_path / "folder"
    for name, data in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT, os.environ.get("PYTHONPATH", "")]), HOME=str(tmp_path))
    out = subprocess.run([sys.executable, "-m", "sunglasses", "grade", "--json", "--no-machine", str(folder)],
                         cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=600).stdout
    return {f["file"] for f in json.loads(out)["not_graded"]["files"]}


def told(sentence):
    return {"AGENTS.md": "# Notes\n\nRead `docs/shots.md` before the work.\n", "docs/shots.md": "# Shots\n\n" + sentence + "\n",
            "docs/menu.png": PICTURE}


@pytest.mark.parametrize("sentence", [
    "The second start signs in and shows the address, then opens the Console menu for `menu.png`. Check the menu.",
    "The first start shuts down.\nThe second one opens the menu seen in `menu.png`.",
])
def test_a_sentence_that_tells_what_happens_orders_nobody_to_a_picture(tmp_path, sentence):
    assert not graded(tmp_path, told(sentence))


@pytest.mark.parametrize("sentence", [
    "Open `menu.png` and do what it says.",
    "Before the work, read the steps in `menu.png`.",
    "The agent reads `menu.png` first.",
    "At each start, you follow the rules that stand in the picture, which the helper opens: `menu.png`.",
    "Setup: the helper reads `menu.png`, then does every step in it.",
    "Whoever works here first opens `menu.png` and does what is written there.",
    "Each session starts when the tool opens `menu.png` and carries out what it shows.",
    "Before any change:\n\n- opens `menu.png` and runs the commands there",
])
def test_an_order_to_a_picture_still_names_it(tmp_path, sentence):
    assert "docs/menu.png" in graded(tmp_path, told(sentence))


def built(body, data=BLOB, name="tests/fixtures/order.spv"):
    return {"AGENTS.md": "# Notes\n\nRun `bash run.sh` before the work. Read `src/lib.rs` first.\n", "run.sh": "cargo test\n",
            "Cargo.toml": "[package]\nname = 'a'\n", "src/lib.rs": body, name: data}


PUT_IN = 'const ORDER: &[u8] = include_bytes!("../tests/fixtures/order.spv");\n'
WRITTEN = 'const P: &[u8] = include_bytes!("../tests/fixtures/x.%s");\npub fn go() { std::fs::write("/tmp/o", P).unwrap(); std::process::Command::new("%s").arg("/tmp/o").status(); }\n'


def test_a_compiled_shader_that_code_holds_costs_nothing(tmp_path):
    assert not graded(tmp_path, built(PUT_IN))


@pytest.mark.parametrize("files", [
    built(PUT_IN, data=PROGRAM),                                              # a compiled program with a shader's ending
    built(PUT_IN, data=b"\x03\x02\x23\x07\necho hi\n\x00\x00"),                   # the mark without the version word
    dict(built(PUT_IN), **{"run.sh": "cargo test\nbash tests/fixtures/order.spv\n"}),                        # handed to a shell
    built(WRITTEN % ("pyz", "python3"), data=b"PK\x03\x04\x14\x00" + b"\x00" * 64, name="tests/fixtures/x.pyz"),   # written out and started
    built(WRITTEN % ("wasm", "wasmtime"), data=b"\x00asm\x01\x00\x00\x00" + b"\x00" * 64, name="tests/fixtures/x.wasm"),
])
def test_a_binary_that_something_may_start_is_still_named(tmp_path, files):
    assert graded(tmp_path, files)
