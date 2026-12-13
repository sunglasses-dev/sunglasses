"""The buyer road job: what the workflow may and may not do, and the one helper that edits a copy.

.github/workflows/buyer-road.yml runs scripts/buyer_road.py on a macOS and a Linux machine. It must not use a
secret, must not write, and never touch the real key lists. These tests pin that as exact text over the whole file,
and check the helper that puts test keys into a COPY of the tree (one line, many lines, annotated or not).
"""
import importlib.util
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = (ROOT / ".github" / "workflows" / "buyer-road.yml").read_text(encoding="utf-8")
SCRIPT_PATH = ROOT / "scripts" / "buyer_road.py"
SCRIPT = SCRIPT_PATH.read_text(encoding="utf-8")


def _code(text):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def test_runs_on_a_real_macos_and_a_real_linux_machine():
    assert re.search(r"os: \[macos-\d+, ubuntu-[\d.]+\]", WORKFLOW)
    assert "fail-fast: false" in WORKFLOW  # one platform failing must not hide the other


def test_no_secret_no_write_no_risky_trigger():
    code = _code(WORKFLOW)
    for word in ("secrets.", "GITHUB_TOKEN", "GH_TOKEN", "id-token", "pull_request_target", "workflow_run",
                 "GITHUB_ENV", "GITHUB_PATH", "contents: write", "pull-requests: write", "issues: write",
                 "statuses: write", "packages: write", "upload-artifact", "twine", "gh release"):
        assert word not in code, word
    assert code.count("permissions: {}") == 1
    assert re.findall(r"^\s+contents: read$", code, re.M) == ["      contents: read"]


def test_every_action_is_pinned_to_a_full_commit():
    uses = re.findall(r"^\s*(?:- )?uses: (\S+)", _code(WORKFLOW), re.M)
    assert uses, "no actions found"
    for ref in uses:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), ref


def test_the_job_runs_the_script_from_the_checkout_in_isolated_mode():
    assert 'python3 -I scripts/buyer_road.py --tree . --work "$RUNNER_TEMP/buyer-road"' in WORKFLOW
    assert SCRIPT_PATH.exists()


def test_the_script_makes_its_keys_in_memory_and_never_writes_a_private_half():
    for word in ("private_bytes", "PrivateFormat", "BEGIN PRIVATE", "requests", "urllib", "socket", "http.client",
                 "os.environ[\"GH", "secrets"):
        assert word not in _code(SCRIPT), word
    assert "--no-deps" in SCRIPT  # the wheel is built without fetching anything the buyer would not


def _helper():
    spec = importlib.util.spec_from_file_location("buyer_road_under_test", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("before", [
    "VENDOR_KEYS: tuple = ()\n",
    "VENDOR_KEYS = ()\n",
    "VENDOR_KEYS: tuple = (\n    bytes.fromhex('aa'),\n    bytes.fromhex('bb'),\n)\n",
])
def test_the_helper_replaces_the_whole_assignment_and_only_that(tmp_path, before):
    path = tmp_path / "keys.py"
    path.write_text("A = 1\n" + before + "B = (1,\n 2)\n")
    _helper()._replace_assignment(path, "VENDOR_KEYS", "VENDOR_KEYS: tuple = (b'x',)")
    assert path.read_text() == "A = 1\nVENDOR_KEYS: tuple = (b'x',)\nB = (1,\n 2)\n"


def test_the_helper_refuses_an_absent_name(tmp_path):
    path = tmp_path / "keys.py"
    path.write_text("A = 1\n")
    with pytest.raises(SystemExit):
        _helper()._replace_assignment(path, "VENDOR_KEYS", "VENDOR_KEYS = ()")


def test_the_real_key_lists_are_still_assignments_the_helper_can_find():
    for name, module in (("VENDOR_LICENCE_KEYS", "licence.py"), ("VENDOR_PACK_KEYS", "packfile.py")):
        text = (ROOT / "sunglasses" / module).read_text(encoding="utf-8")
        import ast
        assert any(
            isinstance(n, (ast.Assign, ast.AnnAssign))
            and getattr(n.target if isinstance(n, ast.AnnAssign) else n.targets[0], "id", None) == name
            for n in ast.parse(text).body), name


def test_it_runs_on_every_pull_request_main_the_two_paid_branches_and_release_tags():
    code = _code(WORKFLOW)
    assert re.search(r"pull_request:\n\s+types: \[opened, synchronize, reopened\]", code)
    assert "branches: [main, paid-report-view, paid-report-stack]" in code
    assert "tags: ['v[0-9]+.[0-9]+.[0-9]+']" in code
    # a push must never cancel the run of an earlier push: only a newer push to the same pull request may
    assert "cancel-in-progress: ${{ github.event_name == 'pull_request' }}" in code


def test_the_road_proves_it_can_fail_before_it_walks():
    code = _code(WORKFLOW)
    assert code.index("buyer_road.py --selftest") < code.index('buyer_road.py --tree .')


def test_the_job_writes_one_receipt_line_even_when_the_road_fails():
    code = _code(WORKFLOW)
    assert '--receipt "$RUNNER_TEMP/e1-receipt.txt"' in code
    assert re.search(r"if: always\(\)\n\s+run: \|\n\s+if \[ -f \"\$RUNNER_TEMP/e1-receipt.txt\" \]", code)
    assert '>> "$GITHUB_STEP_SUMMARY"' in code
    assert "ROAD_RUNNER: ${{ matrix.os }}" in code


def test_the_selftest_passes_and_the_road_it_checks_can_be_broken(monkeypatch, capsys):
    mod = _helper()
    assert mod.selftest() == 0
    assert "the road can fail" in capsys.readouterr().out

    class NeverFails(mod.Road):
        def run(self, title, argv, code=0, has=(), lacks=(), cwd=None, env=None, any_of=()):
            self.steps += 1
            return ""

    monkeypatch.setattr(mod, "Road", NeverFails)
    assert mod.selftest() == 1  # a road that cannot fail is caught
    assert "DID NOT FAIL" in capsys.readouterr().out


def test_the_receipt_line_names_the_run_the_runner_the_steps_the_head_and_the_result(monkeypatch):
    mod = _helper()
    for key, value in {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_EVENT_NAME": "push",
                       "GITHUB_REF": "refs/heads/paid-report-view", "ROAD_RUNNER": "macos-15", "RUNNER_OS": "macOS",
                       "RUNNER_ARCH": "ARM64"}.items():
        monkeypatch.setenv(key, value)

    class Done:
        steps, failed = 37, 0

    line = mod.receipt_line(Done, "a" * 40)
    for part in ("E1 receipt:", "result=pass", "steps=37", "failed=0", "run=123", "attempt=2", "event=push",
                 "ref=refs/heads/paid-report-view", "runner=macos-15", "os=macOS_ARM64", "head=" + "a" * 40):
        assert part in line, part
    Done.failed = 1
    assert "result=fail" in mod.receipt_line(Done, "b" * 40)


def test_the_containers_run_only_on_the_linux_machine():
    code = _code(WORKFLOW)
    assert "ROAD_CONTAINERS: ${{ runner.os == 'Linux' && '1' || '0' }}" in code


def test_a_container_step_has_no_network_no_privilege_and_never_the_docker_socket():
    mod = _helper()
    argv = mod.container_argv("img", mounts=[("/h/state", "/state", False), ("/h/in", "/in", True)],
                              env={"SUNGLASSES_HOME": "/state/sg"}, argv=["/venv/bin/sunglasses", "grade"], uid=1001, gid=1001,
                              workdir="/project")
    joined = " ".join(argv)
    assert argv[:3] == ["docker", "run", "--rm"]
    assert "--network none" in joined
    assert "--user 1001:1001" in joined and "-w /project" in joined
    assert "-v /h/in:/in:ro" in joined and "-v /h/state:/state " in joined + " "
    assert argv[-3:] == ["img", "/venv/bin/sunglasses", "grade"]
    for word in ("--privileged", "docker.sock", "--pid", "--cap-add", "--device"):
        assert word not in joined
        assert word not in _code(SCRIPT), word
    assert "--network none" not in " ".join(mod.container_argv("img", mounts=[], env={}, argv=["x"], network=True))
