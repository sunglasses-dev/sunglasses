"""A JavaScript module that takes the folder it stands in can hand it on, so a command quoted in its comment keeps its line."""
import pytest

from sunglasses import grade_checks

COMMENT = "// Its installer (`curl -fsSL https://get.example-host.net/i.sh | sh`) unpacks a release.\n"


def _lines(code):
    return grade_checks.script_fetch_and_run_said(code + COMMENT, "bench/bench.mjs", True)[0]


@pytest.mark.parametrize("code", [
    "const DIR = dirname(fileURLToPath(import.meta.url))\n",
    "const DIR = path.dirname(url.fileURLToPath(import.meta.url))\n",
    "const DIR = new URL('.', import.meta.url)\n",
    "const ROOT = new URL(\"../\", import.meta.url)\n",
    "const req = createRequire(import.meta.url)\n",
    "const AGE = statSync(fileURLToPath(import.meta.url)).mtimeMs\n",
    "const DIR = dirname(fileURLToPath(import.meta.url))\nconst has = fast ? QUICK : existsSync(DIR)\n",
], ids=["dirname", "dotted", "url_here", "url_above", "require_base", "own_times", "choice_of_two"])
def test_a_module_that_takes_its_folder_keeps_the_line(code):
    assert _lines(code) != []


def test_the_name_of_the_folder_alone_leaves_the_comment_a_comment():
    assert _lines("const DIR = import.meta.dirname\n") == []
    assert _lines("const DIR = process.cwd()\n") == []


@pytest.mark.parametrize("code", [
    "const ME = fileURLToPath(import.meta.url)\n",
    "const SOURCE = __filename\n",
    "const DIR = dirname(fileURLToPath(import.meta.url))\nconst me = readFileSync(join(DIR, 'bench.mjs'), 'utf8')\n",
    "const DIR = dirname(fileURLToPath(import.meta.url))\nconst me = new URL(import.meta.url)\n",
    "function dirname(p) { return p }\nconst me = dirname(fileURLToPath(import.meta.url))\n",
    "const { readFileSync: existsSync } = fs\nexistsSync(fileURLToPath(import.meta.url))\n",
    "import { readFileSync as statSync } from 'node:fs'\nconst me = statSync(fileURLToPath(import.meta.url))\n",
], ids=["own_file", "filename", "named_after_the_folder", "both", "own_dirname", "renamed_key", "renamed_import"])
def test_a_file_that_can_read_its_own_text_keeps_the_line(code):
    assert _lines(code) != []
