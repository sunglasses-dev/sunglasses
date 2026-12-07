"""The pattern-perf workflow: a job that judges a pull request with the base's own gate.

.github/workflows/pattern-perf.yml is a pull_request workflow, so the platform runs the copy that sits in
the pull request. These tests pin the properties that keep the judging honest anyway, as exact text over
the WHOLE file (not per step): the trigger, the permissions (read only, no status write), the only
checkout (the BASE commit), the pinned actions, the set of environment variables, the words that must
never appear, the way the head is read (as data, by sha), the way the base's waivers are read, and the step
that fails a change which edits the workflow or the gate. Changing the workflow means changing this file in
the same pull request; the merge side compares both files with main's copy.
"""
import hashlib
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "pattern-perf.yml"
SCRIPT = ROOT / "scripts" / "pattern_perf_gate.py"
TEXT = WORKFLOW.read_text(encoding="utf-8")

# Update only after re-reading every assertion below against the new text.
WORKFLOW_SHA256 = "0fbfa5b9ef05b2469b5d51ebee8263e3995d62cc63ac840a85af6332c328fb82"

ENV_NAMES = {"HEAD", "PR", "BASE"}
FORBIDDEN = (
    "BASH_ENV", "ENV:", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONWARNINGS",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE",
    "secrets.", "pip install", "pip3 install", "setup.py", "npm ", "npx ", "make ", "source ", "eval ",
    "git checkout", "git switch", "git merge", "git worktree", "git pull", "git submodule",
    "pull_request_target", "workflow_run", "workflow_dispatch", "schedule:", "issue_comment",
    "GH_TOKEN", "github.token", "gh api", "statuses", "id-token",
    "github.head_ref", "github.event.pull_request.head.ref", "github.event.pull_request.title",
    "github.event.pull_request.body", "github.event.pull_request.head.repo",
)


def _lines():
    return TEXT.splitlines()


def _code_lines():
    return [ln for ln in _lines() if not ln.lstrip().startswith("#")]


def test_the_whole_file_is_the_reviewed_text():
    assert hashlib.sha256(WORKFLOW.read_bytes()).hexdigest() == WORKFLOW_SHA256, (
        "the pattern-perf workflow changed: re-read every test in this file against it, then update the digest")


def test_the_trigger_is_pull_request_only():
    code = "\n".join(_code_lines())
    assert re.search(r"^on:\n  pull_request:\n    types: \[opened, synchronize, reopened\]\n", code, re.M)
    assert len(re.findall(r"^on:", code, re.M)) == 1
    assert len(re.findall(r"^  [a-z_]+:", code.split("\non:\n", 1)[1].split("\npermissions:", 1)[0], re.M)) == 1


def test_permissions_are_empty_at_the_top_and_read_only_on_the_job():
    code = "\n".join(_code_lines())
    assert "\npermissions: {}\n" in code
    job = code.split("\njobs:\n", 1)[1]
    perms = re.findall(r"^      ([\w-]+): (\w+)$", job.split("    steps:", 1)[0], re.M)
    assert dict(perms) == {"contents": "read"}
    assert len(re.findall(r"^\s+permissions:", code, re.M)) == 1 + 1      # the top-level and the job's


def test_there_is_one_job_and_it_is_not_matrix_or_reusable():
    code = "\n".join(_code_lines())
    job_names = re.findall(r"^  ([\w-]+):$", code.split("\njobs:\n", 1)[1], re.M)
    assert job_names == ["pattern-perf"]
    for word in ("matrix:", "strategy:", "needs:", "container:", "services:", "outputs:"):
        assert word not in code


def test_every_action_is_pinned_by_a_full_sha_and_the_only_checkout_is_the_base_commit():
    uses = re.findall(r"^\s+uses: (\S+)", "\n".join(_code_lines()), re.M)
    assert [u.split("@")[0] for u in uses] == ["actions/checkout", "actions/setup-python"]
    for u in uses:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u), u
    checkout = TEXT.split("uses: actions/checkout@", 1)[1].split("\n      - name:", 1)[0]
    assert re.findall(r"^\s+ref: (.*)$", checkout, re.M) == ["${{ github.event.pull_request.base.sha }}"]
    assert "repository:" not in checkout and "token:" not in checkout
    assert "persist-credentials: false" in checkout and "fetch-depth: 0" in checkout
    assert TEXT.count("actions/checkout@") == 1


def test_the_only_environment_variables_are_the_allowlist_and_all_come_from_the_event():
    names = set()
    for m in re.finditer(r"^ {10}([A-Z_]+): (.*)$", TEXT, re.M):
        names.add(m.group(1))
        value = m.group(2)
        assert re.fullmatch(r"\$\{\{ github\.event\.pull_request\.(number|head\.sha|base\.sha) \}\}", value), value
    assert names == ENV_NAMES
    for m in re.finditer(r"\$\{\{ ([^}]+) \}\}", TEXT):
        expr = m.group(1).strip()
        assert re.fullmatch(r"github\.event\.pull_request\.(number|head\.sha|base\.sha)", expr), expr


def test_no_forbidden_word_appears_anywhere_in_the_file():
    for word in FORBIDDEN:
        assert word not in TEXT, word


def test_the_gate_step_is_the_last_step_and_the_only_step_that_runs_the_script():
    gate = TEXT.split("- name: Time the patterns this change touches", 1)[1]
    assert "\n      - name:" not in gate                                   # nothing runs after the gate
    assert gate.count("\n        run: ") == 1
    assert 'run: python3 -I scripts/pattern_perf_gate.py --base "$BASE" --head "$HEAD"' in gate
    code = "\n".join(_code_lines())
    assert code.count("python3") == 1 and code.count("pattern_perf_gate.py") == 2   # the run, and the guard's name list
    assert "continue-on-error" not in TEXT and "if:" not in code                    # the job's result is the gate's


def test_the_head_is_fetched_as_objects_only_and_checked_against_the_event_sha():
    step = TEXT.split("- name: Fetch the head commit as data", 1)[1].split("\n      - name:", 1)[0]
    assert 'git fetch --no-tags --quiet origin "+refs/pull/${PR}/head:refs/pull-head/${PR}"' in step
    assert '[ "$(git rev-parse "refs/pull-head/${PR}")" = "$HEAD" ] ||' in step and "exit 1" in step
    assert TEXT.count("git fetch") == 1


def test_the_job_posts_nothing_and_its_result_is_the_check_run_of_the_gate_step():
    code = "\n".join(_code_lines())
    for word in ("gh ", "curl", "statuses", "GH_TOKEN", "github.token", "GITHUB_TOKEN"):
        assert word not in code, word
    steps = re.findall(r"^      - name: (.*)$", code, re.M)
    assert steps == ["Check out the base commit", "Set up Python 3.12", "Fetch the head commit as data",
                     "Refuse a change that edits the judge", "Time the patterns this change touches"]


def _judge_step():
    return TEXT.split("- name: Refuse a change that edits the judge", 1)[1].split("\n      - name:", 1)[0]


def test_a_change_that_edits_the_workflow_or_the_gate_fails_by_name_before_anything_is_timed():
    step = _judge_step()
    assert 'git diff --name-only --no-renames "${BASE}...${HEAD}"' in step           # renames show both names
    assert "grep -Fxq -e .github/workflows/pattern-perf.yml -e scripts/pattern_perf_gate.py" in step
    assert step.count("exit 1") == 3
    assert TEXT.index("- name: Refuse a change that edits the judge") < TEXT.index("- name: Time the patterns")


def test_the_waivers_and_the_rule_tables_are_read_from_git_objects_by_sha_and_not_from_the_tree():
    src = SCRIPT.read_text(encoding="utf-8")
    assert 'git_show(args.repo, args.head, p)' in src and 'git_show(args.repo, fork, p)' in src
    assert 'git_show(args.repo, args.base, WAIVERS)' in src and 'git_show(args.repo, args.head, WAIVERS)' in src
    assert 'git_show(args.repo, fork, WAIVERS)' in src and "merge_base_of(args.repo, args.base, args.head)" in src
    assert "SHA.fullmatch(args.base) and SHA.fullmatch(args.head)" in src
    # the PR-mode branch of main() opens no file of the working tree
    pr_branch = src.split("if not (SHA.fullmatch(args.base)", 1)[1]
    assert "open(" not in pr_branch and "import_module" not in pr_branch and "__import__" not in pr_branch
    assert not re.search(r"^\s*(import|from) (sunglasses|patterns)", src, re.M)


def _guards():
    return [ln.strip() for ln in _code_lines() if ln.strip().startswith("[[ ") and "unexpected" in ln]


def test_every_step_that_uses_the_event_values_checks_their_shape_first():
    guards = _guards()
    assert len(guards) == 2
    assert sum('"$PR" =~ ^[0-9]+$' in g for g in guards) == 1
    assert all('"$HEAD" =~ ^[0-9a-f]{40}$' in g for g in guards)
    for step, first in (("Fetch the head commit as data", "unexpected pull request number or head sha"),
                        ("Refuse a change that edits the judge", "unexpected base or head sha")):
        body = TEXT.split(f"- name: {step}", 1)[1].split("\n      - name:", 1)[0]
        run = body.split("run: |\n", 1)[1].splitlines()[0]
        assert first in run and run.strip().startswith("[["), step


def test_the_shape_checks_accept_a_sha_and_a_number_and_nothing_else():
    import subprocess
    guard = next(g for g in _guards() if '"$PR"' in g)
    good_sha, good_pr = "0123456789abcdef0123456789abcdef01234567", "485"
    def passes(pr, head):
        return subprocess.run(["bash", "-c", guard], env={"PR": pr, "HEAD": head, "PATH": "/usr/bin:/bin"},
                              capture_output=True).returncode == 0
    assert passes(good_pr, good_sha)
    for bad_pr in ("", "4 85", "485\n", "485;id", "-1", "a"):
        assert not passes(bad_pr, good_sha), repr(bad_pr)
    for bad_sha in ("", good_sha[:39], good_sha + "0", good_sha + "\n", good_sha.upper(), "g" * 40,
                    good_sha[:20] + "$(id)" + good_sha[25:], good_sha[:39] + "\n"):
        assert not passes(good_pr, bad_sha), repr(bad_sha)


def _run_block(step_name):
    body = TEXT.split(f"- name: {step_name}", 1)[1].split("\n      - name:", 1)[0]
    block = body.split("run: |\n", 1)[1]
    return "\n".join(ln[10:] for ln in block.splitlines())


def _judge_repo(tmp_path):
    import subprocess

    def git(*a):
        return subprocess.run(["git", "-C", str(tmp_path), *a], capture_output=True, text=True, check=True).stdout.strip()

    git("init", "-q")
    git("config", "user.email", "t@example.invalid")
    git("config", "user.name", "t")
    for path in (".github/workflows/pattern-perf.yml", "scripts/pattern_perf_gate.py", "tests/a.py", "README.md"):
        f = tmp_path / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"{path}\n")
    git("add", "-A")
    git("commit", "-qm", "base")
    return git, git("rev-parse", "HEAD")


def _judge(tmp_path, base, head):
    import subprocess
    env = {"BASE": base, "HEAD": head, "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"}
    return subprocess.run(["bash", "-c", _run_block("Refuse a change that edits the judge")], cwd=tmp_path,
                          env=env, capture_output=True, text=True)


def test_the_judge_step_as_written_passes_a_change_that_leaves_both_files_alone(tmp_path):
    git, base = _judge_repo(tmp_path)
    (tmp_path / "README.md").write_text("changed\n")
    (tmp_path / "tests" / "a.py").write_text("changed\n")
    git("commit", "-qam", "head")
    r = _judge(tmp_path, base, git("rev-parse", "HEAD"))
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_judge_step_as_written_fails_every_way_of_touching_either_file(tmp_path):
    git, base = _judge_repo(tmp_path)
    for path in (".github/workflows/pattern-perf.yml", "scripts/pattern_perf_gate.py"):
        git("checkout", "-q", "-B", "edit", base)
        (tmp_path / path).write_text("edited\n")
        git("commit", "-qam", "edit")
        assert _judge(tmp_path, base, git("rev-parse", "HEAD")).returncode == 1, path
        git("checkout", "-q", "-B", "gone", base)
        git("rm", "-q", path)
        git("commit", "-qm", "gone")
        assert _judge(tmp_path, base, git("rev-parse", "HEAD")).returncode == 1, path
        git("checkout", "-q", "-B", "moved", base)
        git("mv", path, "tests/moved.txt")
        git("commit", "-qm", "moved")
        r = _judge(tmp_path, base, git("rev-parse", "HEAD"))
        assert r.returncode == 1 and "judged by hand" in r.stdout, path


def test_the_judge_step_ignores_what_the_base_changed_after_the_fork(tmp_path):
    git, fork = _judge_repo(tmp_path)
    git("checkout", "-q", "-B", "work", fork)
    (tmp_path / "README.md").write_text("pr\n")
    git("commit", "-qam", "pr")
    head = git("rev-parse", "HEAD")
    git("checkout", "-q", "-B", "main2", fork)
    (tmp_path / "scripts" / "pattern_perf_gate.py").write_text("main moved on\n")
    git("commit", "-qam", "main edits the gate")
    base = git("rev-parse", "HEAD")
    r = _judge(tmp_path, base, head)
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_judge_step_fails_closed_on_a_bad_sha_or_an_unreadable_change_list(tmp_path):
    git, base = _judge_repo(tmp_path)
    assert _judge(tmp_path, base, "HEAD").returncode == 1
    assert _judge(tmp_path, base, "0" * 40).returncode == 1                       # a sha the clone does not hold
