"""A server map that an install made goes away with the last of our entries, and an interrupted install that made it is undone by uninstall.

A config file that holds settings and no server map gets one when `install` is told the command to wrap and a client is named
(`create_map=True`); the record says so, and uninstall takes the map out again. Two cases decide whether the file ends as it began:
an install interrupted after it wrote the file, and two names wrapped in the one map.
"""
import json

import pytest

from sunglasses import install

ORIGINAL = {"theme": "dark", "nested": {"a": 1}}


def _file(tmp_path):
    path = tmp_path / "settings.json"
    path.write_bytes((json.dumps(ORIGINAL, indent=2) + "\n").encode())
    return path


def _install(path, name, home):
    return install.install(str(path), name, artifact=install.resolve_artifact(), home=str(home),
                           argv=["echo", name], create_map=True)


def test_an_install_that_made_the_map_and_was_interrupted_is_undone_by_uninstall(tmp_path, monkeypatch):
    path, home = _file(tmp_path), tmp_path / "records"
    before = path.read_bytes()
    real = install._publish_atomically

    def interrupted(target, data, *, what):
        if what == "the completed record":
            raise KeyboardInterrupt
        return real(target, data, what=what)

    monkeypatch.setattr(install, "_publish_atomically", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _install(path, "probe", home)
    monkeypatch.undo()
    assert path.read_bytes() != before and "mcpServers" in json.loads(path.read_text())      # the file was wrapped
    install.uninstall(str(path), "probe", home=str(home))
    assert path.read_bytes() == before


@pytest.mark.parametrize("leave", [("a", "b"), ("b", "a")], ids=["first in leaves first", "last in leaves first"])
def test_two_names_in_a_map_one_of_them_made_leave_the_file_as_it_began(tmp_path, leave):
    path, home = _file(tmp_path), tmp_path / "records"
    _install(path, "a", home)
    _install(path, "b", home)
    assert set(json.loads(path.read_text())["mcpServers"]) == {"a", "b"}
    install.uninstall(str(path), leave[0], home=str(home))
    assert set(json.loads(path.read_text())["mcpServers"]) == {"a", "b"} - {leave[0]}      # the map stays while one of ours is in it
    install.uninstall(str(path), leave[1], home=str(home))
    assert json.loads(path.read_text()) == ORIGINAL


def test_a_map_that_was_already_there_is_never_taken_out(tmp_path):
    path, home = tmp_path / "settings.json", tmp_path / "records"
    path.write_text(json.dumps({"theme": "dark", "mcpServers": {}}, indent=2) + "\n")
    _install(path, "a", home)
    _install(path, "b", home)
    install.uninstall(str(path), "a", home=str(home))
    install.uninstall(str(path), "b", home=str(home))
    assert json.loads(path.read_text()) == {"theme": "dark", "mcpServers": {}}
