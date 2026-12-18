"""The server a proxy starts does not receive the install marker.

For a client that rejects an unknown key in a server entry (Gemini CLI), `sunglasses install` keeps its marker in the
entry's env as `SUNGLASSES_WRAPPER`. The client hands that env to the proxy process, and the proxy starts the wrapped
server from its own environment. The marker holds the install record, which names the user's home path, so the server
must not see it. Every other variable of the entry still reaches the server: they are the server's own settings.
"""
import io

from sunglasses import child_env, install
from sunglasses.proxy import serve


class _Started(Exception):
    pass


def _env_the_server_gets(tmp_path, monkeypatch, environ):
    seen = {}

    def popen(argv, **kwargs):
        seen["env"] = kwargs.get("env", "inherited")
        raise OSError("not started in this test")

    monkeypatch.setattr(serve.subprocess, "Popen", popen)
    for key in list(serve.os.environ):
        monkeypatch.delenv(key)
    for key, value in environ.items():
        monkeypatch.setenv(key, value)
    serve.main(["--state-root", str(tmp_path / "state"), "--", "some-server", "--flag"],
               stdin=io.BytesIO(b""), stdout=io.BytesIO(), stderr=io.StringIO())
    return seen["env"]


def _ours():
    """The marker value an install of this package writes into a Gemini entry's env."""
    import json
    import sys
    return json.dumps({"artifact": str(install.resolve_artifact().resolve()), "sha256": "c" * 64, "command": sys.executable})


def _home_that_holds(tmp_path, value):
    """A home folder whose install store has a record holding `value` (the proxy looks in `~/.sunglasses/proxy/installs`)."""
    import json
    store = tmp_path / "h" / ".sunglasses" / "proxy" / "installs"
    store.mkdir(parents=True)
    (store / "probe.json").write_text(json.dumps({"installed_entry": {"command": "x", "env": {install.MARKER_ENV: value}}}))
    return str(tmp_path / "h")


def test_the_marker_is_not_in_the_environment_the_server_starts_with(tmp_path, monkeypatch):
    env = _env_the_server_gets(tmp_path, monkeypatch, {
        install.MARKER_ENV: _ours(), "PATH": "/usr/bin", "MY_SERVER_TOKEN": "keep", "HOME": _home_that_holds(tmp_path, _ours())})
    assert env != "inherited", "the server starts with the proxy's whole environment"
    assert install.MARKER_ENV not in env


def test_every_other_variable_still_reaches_the_server(tmp_path, monkeypatch):
    home = _home_that_holds(tmp_path, _ours())
    env = _env_the_server_gets(tmp_path, monkeypatch, {
        install.MARKER_ENV: _ours(), "PATH": "/usr/bin", "MY_SERVER_TOKEN": "keep", "EMPTY": "", "HOME": home})
    assert env == {"PATH": "/usr/bin", "MY_SERVER_TOKEN": "keep", "EMPTY": "", "HOME": home}


def test_a_value_of_the_marker_variable_that_is_the_users_own_reaches_the_server(tmp_path, monkeypatch):
    env = _env_the_server_gets(tmp_path, monkeypatch, {install.MARKER_ENV: "x", "PATH": "/usr/bin", "EMPTY": ""})
    assert env == {install.MARKER_ENV: "x", "PATH": "/usr/bin", "EMPTY": ""}


def test_a_client_that_sets_no_marker_changes_nothing(tmp_path, monkeypatch):
    env = _env_the_server_gets(tmp_path, monkeypatch, {"PATH": "/usr/bin", "HOME": "/h"})
    assert env == {"PATH": "/usr/bin", "HOME": "/h"}


def test_the_name_the_proxy_strips_is_the_name_install_writes():
    assert child_env._MARKER_ENV == install.MARKER_ENV
