"""Every name the package takes from one of its own modules exists there. A merge can drop a function and leave its caller; where the caller
sits inside a `try`, nothing else says so."""
import ast
import importlib
import importlib.util
import inspect
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_GONE = object()


def _missing(source, package):
    """[(line, name)] for what `source`, a module of `package`, takes from a module of ours that does not hold it."""
    tree = ast.parse(source)
    modules, missing = {}, []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.ImportFrom) and node.level):
            continue
        base = importlib.util.resolve_name("." * node.level + (node.module or ""), package)
        owner = importlib.import_module(base)
        for alias in node.names:
            got = getattr(owner, alias.name, _GONE)
            if got is _GONE:
                try:
                    got = importlib.import_module(base + "." + alias.name)
                except ModuleNotFoundError as error:
                    if error.name != base + "." + alias.name:
                        raise
                    missing.append((node.lineno, base + "." + alias.name))
                    continue
            if inspect.ismodule(got):
                modules[alias.asname or alias.name] = got
    def walk(node, local):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            given = node.args.posonlyargs + node.args.args + node.args.kwonlyargs + [node.args.vararg, node.args.kwarg]
            local = local | {arg.arg for arg in given if arg} | {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in modules and node.value.id not in local:
            if not hasattr(modules[node.value.id], node.attr):
                missing.append((node.lineno, node.value.id + "." + node.attr))
        for child in ast.iter_child_nodes(node):
            walk(child, local)

    walk(tree, frozenset())
    return sorted(missing)


def test_no_name_taken_from_our_own_modules_is_missing():
    found = []
    for path in sorted((ROOT / "sunglasses").rglob("*.py")):
        package = ".".join(path.parent.relative_to(ROOT).parts)
        found += [(str(path.relative_to(ROOT)), line, name) for line, name in _missing(path.read_text(encoding="utf-8"), package)]
    assert found == []


def test_a_local_name_that_is_spelled_like_a_module_is_not_one():
    source = "from . import grade_follow\ndef f():\n    grade_follow = 1\n    return grade_follow.anything\n"
    assert _missing(source, "sunglasses") == []


def test_the_check_sees_a_name_that_is_gone():
    source = "from . import grade_follow as follow\nfrom .grade_follow import no_such_thing\nfollow.no_such_function()\n"
    assert _missing(source, "sunglasses") == [(2, "sunglasses.grade_follow.no_such_thing"), (3, "follow.no_such_function")]
