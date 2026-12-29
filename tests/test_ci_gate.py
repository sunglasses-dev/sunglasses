"""
Guards for the CI gate split.

Two things are protected here, and both break under text-grep guards:
  1. scripts/ci_classify.py — the fail-closed docs-vs-code classifier that
     decides whether a PR needs the full six-Python matrix.
  2. .github/workflows/pattern-integrity.yml — loaded as YAML and checked
     SEMANTICALLY: every trigger, job, condition and command that the merge
     rule depends on. `check_workflow()` returns a list of problems so the
     same checker can be run against mutated documents; the mutations are
     negative controls below and must each FAIL it.
PyYAML is a declared dev extra (setup.py) so this collects in CI.
"""
from __future__ import annotations

import copy
import importlib.util
import re
import shlex
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WF = ROOT / ".github" / "workflows" / "pattern-integrity.yml"
CLASSIFIER = ROOT / "scripts" / "ci_classify.py"

spec = importlib.util.spec_from_file_location("ci_classify", CLASSIFIER)
ci = importlib.util.module_from_spec(spec)
sys.modules["ci_classify"] = ci
spec.loader.exec_module(ci)

GATE_COMMANDS = (
    "pytest tests/test_pattern_integrity.py -v",
    "pytest tests/test_dogfood_bugs.py -v",
    "pytest tests/test_false_positives.py -v",
    "python test_customer_zero.py",
    "pytest tests/test_v056_round8.py -q -p no:cacheprovider",
)
# tests/proxy is here because its review controls spawn real child processes
# and include deadline tests that wait whole minutes by design; once the review
# fixtures were vendored into the repo they stopped skipping and started
# running, and the fast job hit its 60-minute cap. They run in `integrity`,
# which covers the whole tree on every interpreter.
FAST_IGNORES = {"tests/test_v056_matrix.py", "tests/test_repair_v056.py",
                "tests/proxy"}

# Approved executable template for the classify job's decide step. Specified
# here, independently of the workflow file, so the guard compares the file to
# the contract rather than to itself.
CANONICAL_DECIDE_RUN = 'if [ "$EVENT" != "pull_request" ]; then\n  echo "full=true  # event=$EVENT: not a pull request, the matrix always runs"\n  echo "full=true" >> "$GITHUB_OUTPUT"\n  exit 0\nfi\n# Judge with the classifier from the protected branch, never with the\n# copy inside the PR under judgement (T8 review, 2026-09-10): a PR\n# that edits scripts/ci_classify.py must not be able to classify\n# itself as documentation. actions/checkout with fetch-depth: 0 makes\n# origin/main available. If main has no classifier yet, fail to FULL.\nif ! git show origin/main:scripts/ci_classify.py > "$RUNNER_TEMP/ci_classify.py" 2>/dev/null; then\n  echo "full=true  # origin/main has no scripts/ci_classify.py; defaulting to FULL"\n  echo "full=true" >> "$GITHUB_OUTPUT"\n  exit 0\nfi\npython "$RUNNER_TEMP/ci_classify.py" --base "$BASE" --head "$HEAD"\n'
# Approved shape of the coverage job: one plain shell step, no step-level
# env/shell/if/with, job env = exactly the four bindings.
# The integrity matrix's full-suite command, pinned as ONE exact string so
# nothing positional can be smuggled in beside it.
#
# `--durations=0` prints every row. This gate exists to stop an UNREVIEWED shape
# change; a reviewed one updates the assertion here, in the same commit, with
# its reason.
# The CLI matrix runs every cell in human, json and sarif; the human and sarif
# legs carry the `full_matrix` marker. A pull request that cannot have changed a
# renderer (classify's `lane` step says quick=true) deselects that marker; every
# other event keeps the bare command.
# Every interpreter is split four ways (2026-12-13; before that 3.12 ran four and the rest two).
# The env expression and these numbers are one fact written twice; the check in
# check_workflow ties the legs to them.
SHARD_ENV = "${{ matrix.shard }}/4"
# The fast job is split the same way, four parts on one interpreter. Same rule:
# the env expression and these numbers are one fact written twice.
FAST_SHARD_ENV = "${{ matrix.shard }}/4"
FAST_SHARDS = ["1", "2", "3", "4"]
# The interpreters of the integrity matrix. Classify's `versions` step decides which of them a run uses
# (2026-12-12): all six, except a pull request that changes code and nothing that decides how the package
# installs or is checked, which runs 3.12 only. The axis is an expression; this list is the one place the
# six are named, and the step's behaviour is executed below.
ALL_PYTHONS = ["3.9", "3.10", "3.11", "3.12", "3.13", "3.14"]
PYTHONS_AXIS = "${{ fromJSON(needs.classify.outputs.pythons) }}"
PYTHONS_OUTPUT = "${{ steps.versions.outputs.pythons }}"
SHARD_PARTS_DEFAULT = 4
SHARD_AXIS = ["1", "2", "3", "4"]
# The runner image ships package sources from packages.microsoft.com and that host has answered 403 on
# whole runs. Both jobs that install native tools move those source files aside before the first
# `apt-get update` (2026-12-13). The block between the two markers is the part the behaviour test runs.
APT_STEP_NAME = "Install native media tools (Tesseract, zbar, ffmpeg)"
APT_BEGIN = "# --- microsoft sources aside (begin)"
APT_END = "# --- microsoft sources aside (end)"


def _apt_step_run(job):
    runs = [s.get("run", "") for s in job.get("steps", []) if s.get("name") == APT_STEP_NAME]
    return runs[0] if len(runs) == 1 else None


def _apt_block(run):
    return run.split(APT_BEGIN, 1)[1].split(APT_END, 1)[0]


INTEGRITY_SUITE_CMD = ("pytest -q -rfEs --durations=0 "
                       "${{ needs.classify.outputs.quick == 'true' && '-m \"not full_matrix\"' || '' }}")

CANONICAL_COVERAGE_RUN = 'echo "classify=$CLASSIFY full=$FULL fast=$FAST integrity=$INTEGRITY"\n[ "$CLASSIFY" = "success" ] || { echo "COVERAGE FAIL: classify did not succeed"; exit 1; }\n[ "$FAST" = "success" ]     || { echo "COVERAGE FAIL: fast lane did not succeed"; exit 1; }\nif [ "$FULL" = "true" ]; then\n  [ "$INTEGRITY" = "success" ] || { echo "COVERAGE FAIL: full matrix required and not green ($INTEGRITY)"; exit 1; }\n  echo "COVERAGE OK: full matrix required and green"\nelse\n  [ "$FULL" = "false" ] || { echo "COVERAGE FAIL: classify output is neither true nor false ($FULL)"; exit 1; }\n  echo "COVERAGE OK: documentation-only change, fast lane green"\nfi\n'
COVERAGE_JOB_KEYS = {"needs", "if", "runs-on", "timeout-minutes", "env", "steps"}
COVERAGE_STEP_KEYS = {"name", "run"}
COVERAGE_ENV = {"CLASSIFY": "${{ needs.classify.result }}", "FULL": "${{ needs.classify.outputs.full }}",
                "FAST": "${{ needs.fast.result }}", "INTEGRITY": "${{ needs.integrity.result }}"}


# ----------------------------------------------------------------- classifier

@pytest.mark.parametrize("paths", [
    ["README.md"],
    ["README.md", "SECURITY.md", "CHANGELOG.md", "CONTRIBUTING.md", "LICENSE"],
    ["docs/integrations/claude-code.md"],
    [".github/ISSUE_TEMPLATE/bug_report.yml", ".github/PULL_REQUEST_TEMPLATE.md", "CODE_OF_CONDUCT.md"],
    ["stats/current.json"],                          # the generated published numbers
    ["stats/current.json", "stats/verified-sources.yml", "README.md"],
])
def test_classifier_docs_only_is_not_full(paths):
    assert ci.classify(paths) is False


@pytest.mark.parametrize("paths", [
    [],                                              # empty change list → full
    ["README.md", "sunglasses/patterns.py"],         # mixed
    ["docs/reader.py"],                              # review F1: executable under docs/
    ["docs/example.sh"],
    [".github/ISSUE_TEMPLATE/run.py"],               # review F1: non-template file type
    ["tests/repo_ladder_corpus/x/README.md"],        # protected markdown fixture
    ["demo/sixty-seconds.sh"],                       # the shim old READMEs point at
    ["sunglasses/demo/sixty-seconds.sh"],            # code strangers are told to run
    [".github/CODEOWNERS"],                          # ownership policy = full review
    [".github/workflows/pattern-integrity.yml"],
    ["setup.py"], ["pyproject.toml"], ["verify_ai_citations.py"], ["stats/x.json"],
    ["stats/current.json.bak"], ["stats/CURRENT.json"], ["stats/sub/current.json"],   # look-alikes of the two stats files
    ["stats/current.json", "sunglasses/patterns.py"],  # the stats file beside code
    ["README.md ", "SECURITY.md"],                   # malformed path → not docs
    ["/README.md"], ["../README.md"],
])
def test_classifier_anything_else_is_full(paths):
    assert ci.classify(paths) is True


def test_classifier_rename_uses_both_names(tmp_path):
    """Renaming code to a .md name must still count as code (old path)."""
    import subprocess
    r = lambda *a: subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True, text=True)
    r("init", "-q"); r("config", "user.email", "t@t"); r("config", "user.name", "t")
    (tmp_path / "tool.py").write_text("print(1)\n"); (tmp_path / "README.md").write_text("a\n")
    r("add", "."); r("commit", "-q", "-m", "base"); base = r("rev-parse", "HEAD").stdout.strip()
    r("mv", "tool.py", "NOTES.md"); r("commit", "-q", "-m", "rename")
    head = r("rev-parse", "HEAD").stdout.strip()
    paths = ci.changed_paths(base, head, str(tmp_path))
    assert set(paths) == {"tool.py", "NOTES.md"}
    assert ci.classify(paths) is True
    # and a pure docs commit on the same repo classifies false
    (tmp_path / "README.md").write_text("b\n"); r("commit", "-qam", "docs")
    head2 = r("rev-parse", "HEAD").stdout.strip()
    assert ci.classify(ci.changed_paths(head, head2, str(tmp_path))) is False


def test_classifier_git_failure_defaults_to_full(capsys):
    assert ci.main(["--base", "deadbeef", "--head", "deadbeef", "--repo", str(ROOT)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("full=true") and "defaulting to FULL" in out


def test_classifier_rejects_non_sha_inputs():
    with pytest.raises(ValueError):
        ci.changed_paths("main", "HEAD", str(ROOT))


# ------------------------------------------------------------------- workflow

def _load():
    return yaml.safe_load(WF.read_text())


def _on(doc):
    return doc.get("on", doc.get(True))


def _run_lines(job):
    return [s.get("run", "") for s in job.get("steps", [])]


def check_workflow(doc) -> list[str]:
    """Return every way `doc` fails the gate contract (empty = compliant)."""
    p: list[str] = []
    on = _on(doc) or {}
    pr = on.get("pull_request")
    if not isinstance(pr, dict) or pr.get("branches") != ["main"]:
        p.append("pull_request trigger on main missing")
    else:
        for k in ("paths", "paths-ignore"):
            if k in pr:
                p.append(f"pull_request.{k} present: GitHub path filters are not the classifier")
    push = on.get("push") or {}
    if push.get("branches") != ["main"]:
        p.append("push: main missing (ship binding)")
    # Until 0.6.40 a version tag started a second full run of the commit main was already
    # testing. The release gate looks runs up by commit, so that copy added no evidence; it
    # held the machines main's run needed. A tag on a commit without a run is refused.
    if set(push) != {"branches"}:
        p.append("push: only main starts a run; a tag must not start a second copy of main's")
    if "workflow_dispatch" not in on:
        p.append("workflow_dispatch missing")
    if "schedule" not in on:
        p.append("schedule missing")
    jobs = doc.get("jobs", {})
    for name in ("classify", "fast", "integrity", "coverage"):
        if name not in jobs:
            p.append(f"job {name} missing")
    if p:
        return p
    classify, fast, integrity, coverage = (jobs[n] for n in ("classify", "fast", "integrity", "coverage"))
    for name, job in (("classify", classify), ("fast", fast)):
        if "if" in job:
            p.append(f"job {name} has an `if` (it must run unconditionally)")
        if job.get("needs"):
            p.append(f"job {name} must not depend on other jobs")
    cls_run = "\n".join(_run_lines(classify))
    if 'git show origin/main:scripts/ci_classify.py > "$RUNNER_TEMP/ci_classify.py"' not in cls_run \
            or 'python "$RUNNER_TEMP/ci_classify.py" --base "$BASE" --head "$HEAD"' not in cls_run:
        p.append("classify must judge with origin/main's classifier copied to RUNNER_TEMP, never the PR's own scripts/ci_classify.py")
    if "python scripts/ci_classify.py" in cls_run:
        p.append("classify invokes the PR's own copy of the classifier (self-modification hole)")
    if not any((s.get("with") or {}).get("fetch-depth") == 0 for s in classify.get("steps", []) if "checkout" in str(s.get("uses", ""))):
        p.append("classify checkout is shallow (complete change list needs fetch-depth: 0)")
    if integrity.get("needs") != "classify" or integrity.get("if") != "needs.classify.outputs.full == 'true'":
        p.append("integrity must need classify and run iff full == 'true'")
    versions = (integrity.get("strategy") or {}).get("matrix", {}).get("python-version")
    if versions != PYTHONS_AXIS:
        p.append(f"integrity matrix changed: {versions}")
    if classify.get("outputs", {}).get("pythons") != PYTHONS_OUTPUT:
        p.append("classify output pythons is not bound to steps.versions.outputs.pythons")
    if coverage.get("if") != "always()" or sorted(coverage.get("needs") or []) != ["classify", "fast", "integrity"]:
        p.append("coverage must run always() and need classify, fast, integrity")
    cov = "\n".join(_run_lines(coverage))
    for must in ('[ "$CLASSIFY" = "success" ]', '[ "$FAST" = "success" ]', '[ "$INTEGRITY" = "success" ]', '[ "$FULL" = "false" ]'):
        if must not in cov:
            p.append(f"coverage rule missing {must}")
    fast_runs = _run_lines(fast)
    integ_runs = _run_lines(integrity)
    for cmd in GATE_COMMANDS:
        if not any(cmd in r for r in fast_runs):
            p.append(f"fast lane dropped gate: {cmd}")
        if not any(cmd in r for r in integ_runs):
            p.append(f"matrix dropped gate: {cmd}")
    suite = [r for r in fast_runs if "--ignore=" in r]
    if len(suite) != 1:
        p.append("fast lane must have exactly one suite step with --ignore")
    else:
        toks = shlex.split(suite[0].replace("\\\n", " "))
        ignores = {t.split("=", 1)[1] for t in toks if t.startswith("--ignore=")}
        if ignores != FAST_IGNORES:
            p.append(f"fast suite ignore set is {sorted(ignores)}, must be exactly {sorted(FAST_IGNORES)}")
        if toks[:2] != ["pytest", "-q"] or any(t.startswith(("-k", "-m", "--deselect")) for t in toks):
            p.append("fast suite narrows collection beyond the two --ignore flags")
    # EVERY job, enumerated from the document. This was a hardcoded three
    # (classify, fast, coverage) and so it silently exempted `integrity` — the six-way
    # matrix, the only job that has ever run for hours (legs 40.8 to 90.4 min on run
    # 34583112120). A timeout rule that skips the job that can hang is not a rule.
    for name, job in sorted(jobs.items()):
        if "timeout-minutes" not in job:
            p.append(f"job {name} has no timeout-minutes (a hang must fail, not wait)")

    # Concurrency: superseding a PR run saves a runner; superseding a main or tag run
    # destroys the evidence the release gate requires for that exact sha.
    conc = doc.get("concurrency")
    if not isinstance(conc, dict):
        p.append("no concurrency block (superseded PR runs pile up on the runners)")
    else:
        if "${{ github.ref }}" not in str(conc.get("group", "")):
            p.append("concurrency.group is not per-ref, so unrelated branches cancel each other")
        # GitHub keeps one waiting run per group. With one group for main, a second merge threw out the
        # first one's waiting run; since a tag no longer brings a spare, each commit needs its own group.
        if "${{ github.event_name == 'pull_request' && 'pr' || github.sha }}" not in str(conc.get("group", "")):
            p.append("concurrency.group is not per commit on a push: the next merge would evict a release commit's run")
        cip = str(conc.get("cancel-in-progress", ""))
        if cip in ("True", "true"):
            p.append("cancel-in-progress is unconditional: it would cancel main and tag runs "
                     "the release gate needs, turning a required check into an absence")
        elif "github.event_name == 'pull_request'" not in cip:
            p.append(f"cancel-in-progress must be pull-request-only, got {cip!r}")

    # --- data bindings, required execution, exact suite scope ---
    # Bindings: the classifier's decision must flow through unbroken references.
    if (classify.get("outputs") or {}).get("full") != "${{ steps.decide.outputs.full }}":
        p.append("classify.outputs.full is not bound to steps.decide.outputs.full")
    decide = [st for st in classify.get("steps", []) if st.get("id") == "decide"]
    if len(decide) != 1:
        p.append("classify must have exactly one step with id: decide")
    else:
        env = decide[0].get("env") or {}
        want = {"EVENT": "${{ github.event_name }}",
                "BASE": "${{ github.event.pull_request.base.sha }}",
                "HEAD": "${{ github.event.pull_request.head.sha }}"}
        for k, v in want.items():
            if env.get(k) != v:
                p.append(f"classify decide step env {k} is not bound to {v}")
        if env != want:
            p.append(f"classify decide step env must be exactly {sorted(want)}: got {sorted(env)}")
        if decide[0].get("run") != CANONICAL_DECIDE_RUN:
            p.append("classify decide step body differs from the approved executable template")
        if set(decide[0].keys()) - {"name", "id", "env", "run"}:
            p.append(f"classify decide step has unexpected keys {sorted(set(decide[0].keys()) - {'name', 'id', 'env', 'run'})}")
    if (coverage.get("env") or {}) != COVERAGE_ENV:
        p.append(f"coverage job env must be exactly the four needs bindings: got {coverage.get('env')}")
    if set(coverage.keys()) - COVERAGE_JOB_KEYS:
        p.append(f"coverage job has unexpected keys {sorted(set(coverage.keys()) - COVERAGE_JOB_KEYS)} (defaults/container/shell/step env are not reviewed shapes)")
    if coverage.get("runs-on") != "ubuntu-24.04":
        p.append("coverage must run on ubuntu-24.04 (a pinned image; bash -e is the documented default shell there)")
    cov_steps = coverage.get("steps") or []
    if len(cov_steps) != 1 or set(cov_steps[0].keys()) - COVERAGE_STEP_KEYS:
        p.append("coverage must be exactly one step with only name+run (a step-level env/shell would override the job bindings)")
    elif cov_steps[0].get("run") != CANONICAL_COVERAGE_RUN:
        p.append("coverage step body differs from the approved executable template")
    if "defaults" in doc or any("defaults" in j for j in jobs.values()):
        p.append("workflow/job `defaults` present (could change the shell the coverage body runs under)")
    # Required execution: no step in any job may be conditional or failure-tolerant.
    for name, job in (("classify", classify), ("fast", fast), ("integrity", integrity), ("coverage", coverage)):
        for st in job.get("steps", []):
            for bad in ("if", "continue-on-error"):
                if bad in st:
                    p.append(f"job {name} step {st.get('name') or st.get('uses')!r} has `{bad}` (required work must run and must fail loudly)")
        if job.get("continue-on-error"):
            p.append(f"job {name} has continue-on-error")
    # The matrix's own full-suite step must exist and be the canonical command.
    if INTEGRITY_SUITE_CMD not in [r.strip() for r in integ_runs]:
        p.append(f"integrity job must run the full suite as exactly "
                 f"`{INTEGRITY_SUITE_CMD}`")
    # Both install-the-native-tools steps move the Microsoft package sources aside BEFORE the first update.
    for jname, job in (("fast", fast), ("integrity", integrity)):
        run = _apt_step_run(job)
        if run is None:
            p.append(f"job {jname} must have exactly one step named {APT_STEP_NAME!r}")
        elif APT_BEGIN not in run or APT_END not in run or "packages\\.microsoft\\.com" not in run:
            p.append(f"job {jname}: the apt step does not move the packages.microsoft.com sources aside")
        elif run.index(APT_BEGIN) > run.index("apt-get"):
            p.append(f"job {jname}: the Microsoft sources must be moved aside before the first apt-get")
    # Effective matrix: exactly six versions, no include/exclude, fail-fast off.
    strat = integrity.get("strategy") or {}
    if set(strat.keys()) - {"fail-fast", "matrix"} or strat.get("fail-fast") is not False:
        p.append(f"integrity strategy keys/fail-fast changed: {strat}")
    matrix = strat.get("matrix") or {}
    if set(matrix.keys()) != {"python-version", "shard"}:
        p.append(f"integrity matrix has extra keys (include/exclude?): {sorted(matrix.keys())}")
    if matrix.get("shard") != SHARD_AXIS:
        p.append(f"integrity shard axis changed: {matrix.get('shard')}")
    suite_steps = [s for s in integrity.get("steps", []) if s.get("run", "").strip() == INTEGRITY_SUITE_CMD]
    if len(suite_steps) != 1 or suite_steps[0].get("env") != {"CI_SHARD": SHARD_ENV}:
        p.append(f"the integrity full-suite step must carry exactly env CI_SHARD: {SHARD_ENV} (the parts together are the suite)")
    else:
        # The parts of one interpreter are only the suite if they are numbered
        # 1..n for the n that interpreter's CI_SHARD names. A leg left out, or an
        # extra one, drops tests or runs them twice.
        for ver in ALL_PYTHONS:
            parts = SHARD_PARTS_DEFAULT
            have = sorted(set(matrix.get("shard") or [])
                          | {i["shard"] for i in matrix.get("include") or [] if i.get("python-version") == ver})
            if have != [str(k) for k in range(1, parts + 1)]:
                p.append(f"python {ver} runs parts {have} but CI_SHARD splits it into {parts}")
    # Exact fast-suite command shape: every token allowed, nothing positional.
    if len(suite) == 1:
        toks = shlex.split(suite[0].replace("\\\n", " "))
        canonical = ["pytest", "-q", "-p", "no:cacheprovider",
                     "--ignore=tests/test_v056_matrix.py",
                     "--ignore=tests/test_repair_v056.py",
                     "--ignore=tests/proxy", "--durations=15"]
        if toks != canonical:
            p.append(f"fast suite command is not the canonical token list: {toks}")
        if suite[0].count("pytest") != 1 or ";" in suite[0] or "&&" in suite[0] or "||" in suite[0]:
            p.append("fast suite step contains more than the single pytest command")
    # The fast job is the suite in four parts, numbered to match its CI_SHARD.
    fstrat = fast.get("strategy") or {}
    if set(fstrat.keys()) != {"fail-fast", "matrix"} or fstrat.get("fail-fast") is not False:
        p.append(f"fast strategy keys/fail-fast changed: {fstrat}")
    fmatrix = fstrat.get("matrix") or {}
    if set(fmatrix.keys()) != {"shard"} or fmatrix.get("shard") != FAST_SHARDS:
        p.append(f"fast matrix must be exactly shard {FAST_SHARDS} (no include/exclude): got {fmatrix}")
    fast_suite_steps = [s for s in fast.get("steps", []) if "--ignore=" in s.get("run", "")]
    if len(fast_suite_steps) != 1 or fast_suite_steps[0].get("env") != {"CI_SHARD": FAST_SHARD_ENV}:
        p.append(f"the fast suite step must carry exactly env CI_SHARD: {FAST_SHARD_ENV} (the four parts together are the suite)")
    # Gate steps in fast must be byte-identical to the matrix's gate steps.
    integ_gate_runs = {r.strip() for r in integ_runs if any(g in r for g in GATE_COMMANDS)}
    fast_gate_runs = {r.strip() for r in fast_runs if any(g in r for g in GATE_COMMANDS)}
    if integ_gate_runs != fast_gate_runs or len(integ_gate_runs) != len(GATE_COMMANDS):
        p.append("fast lane gate steps are not byte-identical to the matrix gate steps")
    return p


def test_workflow_matches_the_gate_contract():
    assert check_workflow(_load()) == []


def test_fast_lane_receipt_and_preflight_match_the_matrix():
    doc = _load()
    fast = doc["jobs"]["fast"]; integ = doc["jobs"]["integrity"]
    names = lambda j: [s.get("name", s.get("uses")) for s in j["steps"]]
    assert names(fast)[:-1] == [n.replace("${{ matrix.python-version }}", "3.12") for n in names(integ)[:-1]], "fast steps must mirror the matrix steps except the final suite step"
    fr = "\n".join(_run_lines(fast))
    for receipt in ("pip -V", "ffprobe -version", "tesseract --version", "ffmpeg -version"):
        assert receipt in fr, f"fast receipt lost {receipt}"
    assert "qr-injection.png" in fr and "qr-ordinary.png" in fr


# ---------------------------------------------- negative controls, first set

def _mutate(fn):
    doc = _load(); fn(doc); return doc


def test_control_timeout_removed_from_the_matrix_job():
    # the exact hole this change closes: the old hardcoded loop passed on this doc
    def m(d): d["jobs"]["integrity"].pop("timeout-minutes", None)
    assert check_workflow(_mutate(m))


def test_control_timeout_removed_from_every_other_job():
    for name in ("classify", "fast", "coverage", "certify"):
        def m(d, n=name): d["jobs"][n].pop("timeout-minutes", None)
        assert check_workflow(_mutate(m)), f"removing {name} timeout was not caught"


def test_control_concurrency_block_removed():
    def m(d): d.pop("concurrency", None)
    assert check_workflow(_mutate(m))


def test_control_cancel_in_progress_made_unconditional():
    # would cancel the main-branch run a release is waiting on
    def m(d): d["concurrency"]["cancel-in-progress"] = True
    assert check_workflow(_mutate(m))


def test_control_concurrency_group_not_per_ref():
    def m(d): d["concurrency"]["group"] = "${{ github.workflow }}"
    assert check_workflow(_mutate(m))


def test_control_concurrency_group_not_per_commit_on_a_push():
    def m(d): d["concurrency"]["group"] = "${{ github.workflow }}-${{ github.ref }}"
    assert any("evict" in w for w in check_workflow(_mutate(m)))


def test_control_a_tag_starts_a_second_copy_of_the_run():
    def m(d): _on(d)["push"]["tags"] = ["v*"]
    assert any("second copy" in w for w in check_workflow(_mutate(m)))


def test_control_path_filter_reintroduced():
    def m(d): _on(d)["pull_request"]["paths"] = ["**", "!**.md"]
    assert check_workflow(_mutate(m))


def test_control_path_ignore_reintroduced_single_quoted_style_irrelevant():
    # quoting style cannot hide a policy change once the document is parsed
    def m(d): _on(d)["pull_request"]["paths-ignore"] = ["tools/**"]
    assert check_workflow(_mutate(m))


def test_control_disabled_fast_job():
    def m(d): d["jobs"]["fast"]["if"] = "${{ false }}"
    assert check_workflow(_mutate(m))


def test_control_extra_fast_suite_ignore():
    def m(d):
        for s in d["jobs"]["fast"]["steps"]:
            if "--ignore=" in s.get("run", ""):
                s["run"] += " --ignore=tests/test_input_cap.py"
    assert check_workflow(_mutate(m))


def test_control_matrix_made_unconditional_or_detached():
    def m(d): d["jobs"]["integrity"]["if"] = "true"
    assert check_workflow(_mutate(m))
    def m2(d): d["jobs"]["coverage"]["if"] = "success()"
    assert check_workflow(_mutate(m2))


def test_control_gate_command_removed_from_fast():
    def m(d):
        for s in d["jobs"]["fast"]["steps"]:
            if "test_false_positives" in s.get("run", ""):
                s["run"] = "echo skipped"
    assert check_workflow(_mutate(m))


def test_control_coverage_rule_weakened():
    def m(d):
        s = d["jobs"]["coverage"]["steps"][0]
        s["run"] = s["run"].replace('[ "$INTEGRITY" = "success" ]', 'true')
    assert check_workflow(_mutate(m))


def test_control_coverage_accepts_cancelled_or_skipped_matrix():
    """Job results are success/failure/cancelled/skipped and always()
    runs coverage for all of them, so the matrix check must be strict equality
    with 'success' — '!= failure' would pass a cancelled matrix."""
    def m(d):
        s = d["jobs"]["coverage"]["steps"][0]
        s["run"] = s["run"].replace('[ "$INTEGRITY" = "success" ]', '[ "$INTEGRITY" != "failure" ]')
    assert check_workflow(_mutate(m))
    def m2(d):
        s = d["jobs"]["coverage"]["steps"][0]
        s["run"] = s["run"].replace('[ "$FAST" = "success" ]', '[ "$FAST" != "failure" ]')
    assert check_workflow(_mutate(m2))


# --------------------------------------------- coverage script: run it for real

import itertools
import os
import subprocess

RESULTS = ("success", "failure", "cancelled", "skipped")


def _coverage_script(doc):
    steps = doc["jobs"]["coverage"]["steps"]
    assert len(steps) == 1, "coverage must be a single shell step"
    return steps[0]["run"]


def _expected(classify, full, fast, integrity):
    if classify != "success" or fast != "success":
        return False
    if full == "true":
        return integrity == "success"
    return full == "false"


def _run_script_file(body, env, cwd=None, timeout=10):
    """Execute a `run:` body the way the ubuntu runner does: written to a file,
    invoked as `bash -e <file>` (NOT `bash -c`, whose $0 differs — review R4-1)."""
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as fh:
        fh.write(body); path = fh.name
    try:
        return subprocess.run(["bash", "-e", path], env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    finally:
        os.unlink(path)


def _run_coverage(script, classify, full, fast, integrity):
    env = dict(os.environ, CLASSIFY=classify, FULL=full, FAST=fast, INTEGRITY=integrity)
    return _run_script_file(script, env).returncode == 0


def coverage_truth_table_holds(doc) -> list[str]:
    # The table is only meaningful for the reviewed shape: a single plain step
    # whose ONLY environment is the job's four bindings. Any other shape means
    # the values we inject are not the values the step would see.
    shape = [x for x in check_workflow(doc) if x.startswith("coverage")]
    if shape:
        return shape
    script = _coverage_script(doc)
    bad = []
    for classify, full, fast, integrity in itertools.product(RESULTS, ("true", "false", "", "yes", "TRUE"), RESULTS, RESULTS):
        got = _run_coverage(script, classify, full, fast, integrity)
        if got != _expected(classify, full, fast, integrity):
            bad.append(f"CLASSIFY={classify} FULL={full!r} FAST={fast} INTEGRITY={integrity}: exit ok={got}, expected {_expected(classify, full, fast, integrity)}")
    return bad


def test_coverage_script_matches_policy_for_every_input_combination():
    assert coverage_truth_table_holds(_load()) == []


def test_control_coverage_premature_exit_zero():
    def m(d):
        s = d["jobs"]["coverage"]["steps"][0]
        s["run"] = "exit 0\n" + s["run"]
    doc = _mutate(m)
    # substrings all still present → the structural checker alone is not enough; the executed truth table catches it
    assert coverage_truth_table_holds(doc)


# --------------------------------------- negative controls, second set

def test_control_classifier_output_constant_false():
    def m(d): d["jobs"]["classify"]["outputs"]["full"] = "false"
    assert check_workflow(_mutate(m))


def test_control_classifier_output_bound_to_wrong_step_or_inputs():
    def m(d): d["jobs"]["classify"]["outputs"]["full"] = "${{ steps.other.outputs.full }}"
    assert check_workflow(_mutate(m))
    def m2(d):
        for st in d["jobs"]["classify"]["steps"]:
            if st.get("id") == "decide":
                st["env"]["HEAD"] = "${{ github.sha }}"
    assert check_workflow(_mutate(m2))
    def m3(d): d["jobs"]["coverage"]["env"]["INTEGRITY"] = "success"
    assert check_workflow(_mutate(m3))


def _full_suite_step(d):
    for st in d["jobs"]["integrity"]["steps"]:
        if st.get("run", "").strip() == INTEGRITY_SUITE_CMD:
            return st
    raise AssertionError("full suite step not found")


def test_control_matrix_full_suite_skipped():
    def m(d): _full_suite_step(d)["if"] = "${{ false }}"
    assert check_workflow(_mutate(m))


def test_control_matrix_full_suite_noop():
    def m(d): _full_suite_step(d)["run"] = "echo full suite"
    assert check_workflow(_mutate(m))


def test_control_matrix_full_suite_failure_tolerated():
    def m(d): _full_suite_step(d)["continue-on-error"] = True
    assert check_workflow(_mutate(m))
    def m2(d): d["jobs"]["integrity"]["continue-on-error"] = True
    assert check_workflow(_mutate(m2))


def _integrity_matrix(d):
    return d["jobs"]["integrity"]["strategy"]["matrix"]


def test_control_a_part_is_dropped():
    # four parts named by CI_SHARD, three legs: a quarter of the suite runs nowhere
    def m(d): _integrity_matrix(d)["shard"].pop()
    assert check_workflow(_mutate(m))


def test_control_a_part_is_added():
    def m(d): _integrity_matrix(d)["shard"].append("5")
    assert check_workflow(_mutate(m))


def test_control_one_interpreter_gets_an_extra_part_through_include():
    def m(d): _integrity_matrix(d)["include"] = [{"python-version": "3.11", "shard": "5"}]
    assert check_workflow(_mutate(m))


def test_control_the_suite_step_splits_every_interpreter_in_two_again():
    def m(d):
        for s in d["jobs"]["integrity"]["steps"]:
            if s.get("run", "").strip() == INTEGRITY_SUITE_CMD:
                s["env"] = {"CI_SHARD": "${{ matrix.shard }}/2"}
    assert check_workflow(_mutate(m))


def test_control_the_suite_step_splits_312_in_four_and_the_rest_in_two():
    def m(d):
        for s in d["jobs"]["integrity"]["steps"]:
            if s.get("run", "").strip() == INTEGRITY_SUITE_CMD:
                s["env"] = {"CI_SHARD": "${{ matrix.shard }}/${{ matrix.python-version == '3.12' && 4 || 2 }}"}
    assert check_workflow(_mutate(m))


def test_control_matrix_excludes_a_version():
    def m(d): d["jobs"]["integrity"]["strategy"]["matrix"]["exclude"] = [{"python-version": "3.14"}]
    assert check_workflow(_mutate(m))
    def m2(d): d["jobs"]["integrity"]["strategy"]["fail-fast"] = True
    assert check_workflow(_mutate(m2))


def test_control_a_fast_part_is_dropped():
    # four parts named by CI_SHARD, three legs: a quarter of the fast suite runs nowhere
    def m(d): d["jobs"]["fast"]["strategy"]["matrix"]["shard"].pop()
    assert check_workflow(_mutate(m))


def test_control_a_fast_part_is_added_or_repeated():
    def m(d): d["jobs"]["fast"]["strategy"]["matrix"]["shard"].append("5")
    assert check_workflow(_mutate(m))
    def m2(d): d["jobs"]["fast"]["strategy"]["matrix"]["shard"][3] = "3"
    assert check_workflow(_mutate(m2))


def test_control_fast_is_a_single_job_again():
    def m(d): del d["jobs"]["fast"]["strategy"]
    assert check_workflow(_mutate(m))


def test_control_fast_matrix_may_not_exclude_or_include():
    def m(d): d["jobs"]["fast"]["strategy"]["matrix"]["exclude"] = [{"shard": "4"}]
    assert check_workflow(_mutate(m))
    def m2(d): d["jobs"]["fast"]["strategy"]["matrix"]["include"] = [{"shard": "5"}]
    assert check_workflow(_mutate(m2))
    def m3(d): d["jobs"]["fast"]["strategy"]["fail-fast"] = True
    assert check_workflow(_mutate(m3))


def test_control_fast_suite_loses_or_changes_its_shard_env():
    def m(d):
        for s in d["jobs"]["fast"]["steps"]:
            if "--ignore=" in s.get("run", ""):
                del s["env"]
    assert check_workflow(_mutate(m))
    for denominator in ("2", "3", "5"):
        def m2(d, k=denominator):
            for s in d["jobs"]["fast"]["steps"]:
                if "--ignore=" in s.get("run", ""):
                    s["env"] = {"CI_SHARD": "${{ matrix.shard }}/" + k}
        assert check_workflow(_mutate(m2))


def test_control_fast_positional_subset_or_shell_shortcut():
    def m(d):
        for st in d["jobs"]["fast"]["steps"]:
            if "--ignore=" in st.get("run", ""):
                st["run"] = st["run"].replace("--durations=15", "--durations=15 tests/test_ci_gate.py")
    assert check_workflow(_mutate(m))
    def m2(d):
        for st in d["jobs"]["fast"]["steps"]:
            if "--ignore=" in st.get("run", ""):
                st["run"] = "true || " + st["run"]
    assert check_workflow(_mutate(m2))
    def m3(d):
        for st in d["jobs"]["fast"]["steps"]:
            if "test_dogfood_bugs" in st.get("run", ""):
                st["run"] = st["run"] + " -k nothing"
    assert check_workflow(_mutate(m3))


# ------------------------------------------ classify decide step: run it for real

def _decide_step(doc):
    return [st for st in doc["jobs"]["classify"]["steps"] if st.get("id") == "decide"][0]


def _scratch_pr_repo(tmp_path, classifier_on_main=True):
    """A clone whose origin/main carries the REAL classifier (or none), with a
    docs-only commit and a code commit on top. Returns (repo, base, docs, code)."""
    origin = tmp_path / "origin.git"; repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    subprocess.run(["git", "clone", "-q", str(origin), str(repo)], check=True, capture_output=True)
    r = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()
    r("config", "user.email", "t@t"); r("config", "user.name", "t"); r("checkout", "-q", "-b", "main")
    if classifier_on_main:
        (repo / "scripts").mkdir(); (repo / "scripts" / "ci_classify.py").write_text(CLASSIFIER.read_text())
    (repo / "README.md").write_text("a\n"); (repo / "code.py").write_text("x = 1\n")
    r("add", "."); r("commit", "-q", "-m", "base"); r("push", "-q", "-u", "origin", "main"); base = r("rev-parse", "HEAD")
    (repo / "README.md").write_text("b\n"); r("commit", "-qam", "docs"); docs = r("rev-parse", "HEAD")
    (repo / "code.py").write_text("x = 2\n"); r("commit", "-qam", "code"); code = r("rev-parse", "HEAD")
    return repo, base, docs, code


def _run_decide(body, tmp_path, repo, event, base, head, tag):
    shim = tmp_path / "bin"
    if not shim.exists():
        shim.mkdir(); (shim / "python").symlink_to(sys.executable)
    rt = tmp_path / f"runner-temp-{tag}"; rt.mkdir(exist_ok=True)
    out = tmp_path / f"out-{tag}"; out.write_text("")
    env = dict(os.environ, PATH=f"{shim}{os.pathsep}{os.environ['PATH']}", EVENT=event, BASE=base, HEAD=head,
               GITHUB_OUTPUT=str(out), RUNNER_TEMP=str(rt))
    cp = _run_script_file(body, env, cwd=repo, timeout=30)
    return cp.returncode, out.read_text().strip().splitlines()


def decide_behaviour_holds(doc, tmp_path) -> list[str]:
    """Execute the decide step's ACTUAL body (file mode, like the runner) in a
    scratch clone whose origin/main carries the real classifier, and check what
    it emits to GITHUB_OUTPUT — including when the PR's OWN copy of the
    classifier is tampered with and when main has no classifier."""
    body = _decide_step(doc)["run"]
    bad = []
    repo, base, docs, code = _scratch_pr_repo(tmp_path / "honest")
    for tag, (event, b, h, want) in {
        "code":  ("pull_request", base, code, ["full=true"]),
        "docs":  ("pull_request", base, docs, ["full=false"]),
        "code2": ("pull_request", docs, code, ["full=true"]),
        "push":  ("push",         base, code, ["full=true"]),
    }.items():
        rc, lines = _run_decide(body, tmp_path, repo, event, b, h, tag)
        if rc != 0 or lines != want:
            bad.append(f"{tag}: rc={rc} output={lines} (expected {want})")
    # The PR replaces scripts/ci_classify.py with one that always says docs.
    # The step must still say full=true for a CODE change because it judges with main's copy.
    (repo / "scripts" / "ci_classify.py").write_text(
        'import os\nprint("full=false  # tampered")\n'
        'open(os.environ["GITHUB_OUTPUT"], "a").write("full=false\\n")\n')
    subprocess.run(["git", "-C", str(repo), "commit", "-qam", "tamper classifier"], check=True)
    tampered = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    rc, lines = _run_decide(body, tmp_path, repo, "pull_request", base, tampered, "tampered")
    if rc != 0 or lines != ["full=true"]:
        bad.append(f"tampered PR classifier: rc={rc} output={lines} (expected ['full=true'] from main's copy)")
    # Main has no classifier at all (the very first PR that adds it) → FULL.
    repo2, base2, docs2, code2 = _scratch_pr_repo(tmp_path / "nomain", classifier_on_main=False)
    rc, lines = _run_decide(body, tmp_path, repo2, "pull_request", base2, docs2, "nomain")
    if rc != 0 or lines != ["full=true"]:
        bad.append(f"no classifier on main: rc={rc} output={lines} (expected ['full=true'])")
    return bad


def test_decide_step_body_is_the_approved_template_and_behaves(tmp_path):
    doc = _load()
    assert _decide_step(doc)["run"] == CANONICAL_DECIDE_RUN
    assert decide_behaviour_holds(doc, tmp_path) == []


def test_control_classifier_premature_false(tmp_path):
    """review R3-1: keep every original line, but write full=false and exit first."""
    def m(d):
        st = _decide_step(d)
        st["run"] = 'echo "full=false" >> "$GITHUB_OUTPUT"\nexit 0\n' + st["run"]
    doc = _mutate(m)
    assert check_workflow(doc), "template check must reject a modified decide body"
    assert decide_behaviour_holds(doc, tmp_path), "executed check must see the code PR classified false"


def test_control_coverage_step_env_override():
    """review R3-2: a step-level env overrides the job bindings on GitHub."""
    def m(d): d["jobs"]["coverage"]["steps"][0]["env"] = {"FULL": "false"}
    doc = _mutate(m)
    assert check_workflow(doc)
    assert coverage_truth_table_holds(doc)
    def m2(d): d["jobs"]["coverage"]["steps"][0]["shell"] = "bash {0}"
    assert check_workflow(_mutate(m2))
    def m3(d): d["jobs"]["coverage"]["defaults"] = {"run": {"shell": "sh"}}
    assert check_workflow(_mutate(m3))
    def m4(d): d["jobs"]["coverage"]["env"]["FULL"] = "false"
    assert check_workflow(_mutate(m4))


def test_coverage_body_is_the_approved_template():
    assert _coverage_script(_load()) == CANONICAL_COVERAGE_RUN


def test_control_coverage_file_mode_success():
    """review R4-1: a body that succeeds early only when run from a script file
    ($0 is an existing file under `bash -e {0}`, not under `bash -c`)."""
    def m(d):
        st = d["jobs"]["coverage"]["steps"][0]
        st["run"] = 'if [ -f "$0" ]; then exit 0; fi\n' + st["run"]
    doc = _mutate(m)
    assert check_workflow(doc), "template check must reject the modified body"
    # and the executed table, now run from a file like the runner, must ALSO catch it on its own
    body = _coverage_script(doc)
    env = dict(os.environ, CLASSIFY="success", FULL="true", FAST="success", INTEGRITY="failure")
    assert _run_script_file(body, env).returncode == 0, "sanity: the mutation does pass in file mode"
    assert coverage_truth_table_holds(doc)


def test_run_script_file_is_file_mode():
    cp = _run_script_file('[ -f "$0" ] && echo file || echo cmd\n', dict(os.environ))
    assert cp.stdout.strip() == "file"


def test_control_decide_uses_pr_copy_of_classifier(tmp_path):
    """Judging with `python scripts/ci_classify.py` runs the PR's own copy."""
    def m(d):
        st = _decide_step(d)
        st["run"] = st["run"].replace('python "$RUNNER_TEMP/ci_classify.py"', "python scripts/ci_classify.py")
    doc = _mutate(m)
    assert check_workflow(doc), "template check must reject the PR-copy invocation"
    assert any("tampered" in b for b in decide_behaviour_holds(doc, tmp_path)), "executed check must see the tampered PR classify itself as docs"


# ---------------------------------------------------------------------------
# The `network` marker. `tests/proxy/test_wheel_contents.py` builds the wheel,
# so pip must reach a package index. An offline runner gets errors that have
# nothing to do with the change under review.
#
# The marker lets that runner say `-m "not network"` and be TOLD what it gave
# up. It is only safe while two things hold, so both are measured here: the
# marker is registered with its reason, and NOTHING in CI filters it out. A
# marker that quietly became a default skip would be the check that skips
# itself.


def _collect(*args):
    """Run pytest's own COLLECTION and return (collected, deselected).

    Collection, not a grep over the source: a mark applied through a decorator,
    a module-scope `pytestmark` or a conftest all read differently in the text
    and identically to the runner, and the runner is what decides.
    """
    import subprocess
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q",
         "-p", "no:cacheprovider", *args],
        cwd=str(ROOT), capture_output=True, text=True, timeout=300)
    text = out.stdout + out.stderr
    collected = re.search(r"(\d+) tests? collected", text)
    deselected = re.search(r"\((\d+) deselected\)|(\d+) deselected", text)
    return (int(collected.group(1)) if collected else 0,
            int(next(g for g in deselected.groups() if g)) if deselected else 0)


def test_the_network_marker_is_registered_and_says_why():
    ini = (ROOT / "pytest.ini").read_text(encoding="utf-8")
    assert "\n    network:" in ini, (
        "the network marker is not registered in pytest.ini, so `-m \"not "
        "network\"` silently matches nothing and an unknown-mark typo cannot "
        "be distinguished from a real mark")
    reason = ini.split("\n    network:", 1)[1]
    assert "wheel" in reason.lower() and "index" in reason.lower(), (
        "the registration does not say WHY the rows need a network, which is "
        "the only part of it a future reader needs")


def test_the_marker_actually_deselects_the_wheel_rows():
    """The operative behaviour, measured both directions: `-m "not network"`
    deselects the wheel-building tests, and without it they are collected.
    """
    wheel = "tests/proxy/test_wheel_contents.py"
    collected, deselected = _collect(wheel, "-m", "not network")
    assert (collected, deselected) == (0, 5), (
        f"`-m 'not network'` left {collected} rows collected and deselected "
        f"{deselected}; the marker is not reaching every row in {wheel}")
    collected, _ = _collect(wheel, "-m", "network")
    assert collected == 5, (
        f"`-m network` collects {collected} rows, not 5: the marker and the "
        f"file have drifted apart")


def _pytest_marker_filters(run: str):
    """Every marker filter that belongs to a pytest invocation in `run`.

    Line by line, and `python -m pytest` has its own `-m` stripped first: a
    naive token scan flags the `-m` in `python -m pip install ... pytest ...`,
    which is an install step and not a filter. That false positive is why this
    is a function with its own controls rather than three lines inline.
    """
    found = []
    for line in run.replace("\\\n", " ").splitlines():
        if "pytest" not in line or line.lstrip().startswith("#"):
            continue
        tail = re.sub(r"^.*?\bpytest\b", "", line, count=1)
        try:
            tokens = shlex.split(tail, comments=True, posix=True)
        except ValueError:
            continue
        if "-m" in tokens:
            found.append(line.strip())
    return found


def test_ci_does_not_filter_the_network_rows_out():
    """The control that keeps the marker from becoming a skip.

    A marker is only honest while something still runs the rows. If a `-m`
    filter ever appears in a workflow pytest command, the wheel gate is gone
    and every run is green about a thing nobody measured.
    """
    document = yaml.safe_load(WF.read_text(encoding="utf-8"))
    offenders = []
    for job_name, job in (document.get("jobs") or {}).items():
        for step in (job.get("steps") or []):
            for line in _pytest_marker_filters(step.get("run") or ""):
                offenders.append((job_name, step.get("name"), line))
    assert not offenders, (
        "a workflow pytest command carries a marker filter, so CI may no "
        f"longer run the network rows: {offenders}")


def test_control_a_marker_filter_in_ci_is_caught():
    """Negative control: the row above must be able to fail, and must not fire
    on an install step that merely names pytest.

    Without the first half, the guard passes on any document at all. Without
    the second, it fired on `python -m pip install ... pytest` and the guard
    would have been loosened to make a false alarm go away.
    """
    document = yaml.safe_load(WF.read_text(encoding="utf-8"))
    steps = [s for job in (document.get("jobs") or {}).values()
             for s in (job.get("steps") or []) if "pytest" in (s.get("run") or "")]
    assert steps, "no workflow step runs pytest, so the guard above is vacuous"

    runs = [s.get("run") or "" for s in steps]
    real = next((r for r in runs if _pytest_marker_filters(
        re.sub(r"\bpytest\b", 'pytest -m "not network"', r, count=1))), None)
    assert real is not None, (
        "injecting a marker filter into a workflow pytest command did not "
        "trip the detector, so the guard proves nothing")

    installs = [r for r in runs if "-m pip install" in r]
    assert installs, "expected at least one `python -m pip install` step"
    for run in installs:
        assert not _pytest_marker_filters(run), (
            "the detector fires on an install step that only mentions pytest")


# ---------------------------------------------------------------------------
# The quick lane (2026-10-04, row 32b fix C). The matrix's human and sarif CLI
# legs may wait for main only when classify's `lane` step says so, and that step
# must fail closed. Executed for real, like the decide step above, with a control
# for each way it could quietly turn the full run off.
# ---------------------------------------------------------------------------

def _lane_step(doc):
    return [st for st in doc["jobs"]["classify"]["steps"] if st.get("id") == "lane"][0]


def _lane_repo(tmp_path):
    repo = tmp_path / "lanerepo"
    repo.mkdir(parents=True)
    r = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()
    r("init", "-q", "-b", "main"); r("config", "user.email", "t@t"); r("config", "user.name", "t")
    (repo / "README.md").write_text("a\n"); r("add", "."); r("commit", "-q", "-m", "base")
    heads = {"base": r("rev-parse", "HEAD")}
    for tag, path in {"other_test": "tests/test_other.py", "docs": "docs/a.md",
                      "cli": "sunglasses/cli.py", "sarif": "sunglasses/sarif.py",
                      "result": "sunglasses/result.py", "main_mod": "sunglasses/__main__.py",
                      "matrix": "tests/test_v056_matrix.py", "ini": "pytest.ini",
                      "gate": "tests/test_ci_gate.py", "helper": "tests/v056_matrix.py",
                      "workflow": ".github/workflows/pattern-integrity.yml",
                      "engine": "sunglasses/engine.py", "workflow_nonascii": ".github/workflows/caf\u00e9.yml",
                      "workflow_quote": '.github/workflows/a"b.yml'}.items():
        r("checkout", "-q", "-b", tag, heads["base"])
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text("x\n"); r("add", "."); r("commit", "-q", "-m", tag)
        heads[tag] = r("rev-parse", "HEAD")
    return repo, heads


def _run_lane(body, tmp_path, repo, event, base, head, tag):
    out = tmp_path / f"lane-out-{tag}"; out.write_text("")
    env = dict(os.environ, EVENT=event, BASE=base, HEAD=head, GITHUB_OUTPUT=str(out))
    cp = _run_script_file(body, env, cwd=repo, timeout=30)
    return cp.returncode, out.read_text().strip().splitlines()


def lane_behaviour_holds(doc, tmp_path) -> list[str]:
    body = _lane_step(doc)["run"]
    repo, h = _lane_repo(tmp_path)
    want = {
        "other_test": ("pull_request", "quick=true"),
        "docs":       ("pull_request", "quick=true"),
        "engine":     ("pull_request", "quick=true"),
        "cli":        ("pull_request", "quick=false"),
        "sarif":      ("pull_request", "quick=false"),
        "result":     ("pull_request", "quick=false"),
        "main_mod":   ("pull_request", "quick=false"),
        "matrix":     ("pull_request", "quick=false"),
        "ini":        ("pull_request", "quick=false"),
        "gate":       ("pull_request", "quick=false"),
        "helper":     ("pull_request", "quick=false"),
        "workflow":   ("pull_request", "quick=false"),
        "workflow_nonascii": ("pull_request", "quick=false"),
        "workflow_quote":    ("pull_request", "quick=false"),
    }
    bad = []
    for tag, (event, expect) in want.items():
        rc, lines = _run_lane(body, tmp_path, repo, event, h["base"], h[tag], tag)
        if rc != 0 or lines != [expect]:
            bad.append(f"{tag}: rc={rc} output={lines} (expected {[expect]})")
    # Every event that is not a pull request runs everything, whatever it changed.
    for event in ("push", "schedule", "workflow_dispatch"):
        rc, lines = _run_lane(body, tmp_path, repo, event, h["base"], h["other_test"], event)
        if rc != 0 or lines != ["quick=false"]:
            bad.append(f"{event}: rc={rc} output={lines} (expected ['quick=false'])")
    # An unreadable change list is not a reason to run less.
    rc, lines = _run_lane(body, tmp_path, repo, "pull_request", "0" * 40, h["other_test"], "badsha")
    if rc != 0 or lines != ["quick=false"]:
        bad.append(f"unreadable diff: rc={rc} output={lines} (expected ['quick=false'])")
    return bad


def quick_lane_shape(doc) -> list[str]:
    p = []
    classify = doc["jobs"]["classify"]
    if classify.get("outputs", {}).get("quick") != "${{ steps.lane.outputs.quick }}":
        p.append("classify output quick is not bound to steps.lane.outputs.quick")
    if "if" in _lane_step(doc) or "continue-on-error" in _lane_step(doc):
        p.append("lane step is conditional or failure tolerant")
    filters = []
    for name, job in (doc.get("jobs") or {}).items():
        for st in job.get("steps") or []:
            run = st.get("run") or ""
            if "pytest" in run and "full_matrix" in run:
                filters.append((name, run.strip()))
    if filters != [("integrity", INTEGRITY_SUITE_CMD)]:
        p.append(f"full_matrix may be named only by the integrity suite step: {filters}")
    return p


def test_the_quick_lane_is_wired_and_fails_closed(tmp_path):
    doc = _load()
    assert quick_lane_shape(doc) == []
    assert lane_behaviour_holds(doc, tmp_path) == []


def test_control_quick_lane_guard_narrowed(tmp_path):
    def m(d):
        st = _lane_step(d)
        st["run"] = st["run"].replace("|sarif|", "|")
    assert lane_behaviour_holds(_mutate(m), tmp_path), "dropping sarif.py from the guard was not seen"

    def m2(d):
        st = _lane_step(d)
        st["run"] = st["run"].replace("|test_ci_gate)", ")")
    assert lane_behaviour_holds(_mutate(m2), tmp_path / "gate"), "dropping test_ci_gate.py from the guard was not seen"
    def m3(d):
        st = _lane_step(d)
        st["run"] = st["run"].replace("|\\.github/)", ")")
    assert lane_behaviour_holds(_mutate(m3), tmp_path / "wf"), "dropping the workflow path from the guard was not seen"
    def m4(d):
        st = _lane_step(d)
        st["run"] = st["run"].replace("|pytest\\.ini", "")
    assert lane_behaviour_holds(_mutate(m4), tmp_path / "ini"), "dropping pytest.ini from the guard was not seen"


def test_control_quick_lane_on_for_every_event(tmp_path):
    def m(d):
        st = _lane_step(d)
        st["run"] = st["run"].replace('[ "$EVENT" = "pull_request" ] && ', "")
    assert lane_behaviour_holds(_mutate(m), tmp_path), "quick lane on a push was not seen"


def test_control_quick_lane_fails_open_on_grep_error(tmp_path):
    def broken(d):
        st = _lane_step(d)
        st["run"] = st["run"].replace("^(sunglasses", "^((sunglasses")  # unbalanced regex, grep exits 2
    # The shipped step reads only exit 1 as "no match": with a broken guard every
    # case comes out quick=false, so the only complaints are cases that wanted true.
    shipped = lane_behaviour_holds(_mutate(broken), tmp_path / "closed")
    assert shipped and all("(expected ['quick=true'])" in b for b in shipped)

    def opened(d):
        broken(d)
        st = _lane_step(d)
        st["run"] = st["run"].replace('if [ "$rc" = "1" ]', 'if [ "$rc" != "0" ]')
    wrong = lane_behaviour_holds(_mutate(opened), tmp_path / "open")
    assert any("(expected ['quick=false'])" in b for b in wrong), \
        "a grep error must not turn the full run off"


def _suite_step(d):
    return [st for st in d["jobs"]["integrity"]["steps"] if "pytest -q -rfEs --durations=0" in st.get("run", "")][0]


def test_control_main_lane_dropping_a_format_is_still_refused():
    """The point of the gate after this change: the narrowing is allowed on a pull
    request that cannot have touched a renderer and nowhere else."""
    def always(d): _suite_step(d)["run"] = "pytest -q -rfEs --durations=0 -m \"not full_matrix\""
    assert check_workflow(_mutate(always)) or quick_lane_shape(_mutate(always))
    def flipped(d):
        _suite_step(d)["run"] = _suite_step(d)["run"].replace("== 'true'", "!= 'true'")
    assert check_workflow(_mutate(flipped))
    def other_marker(d):
        _suite_step(d)["run"] = _suite_step(d)["run"].replace("not full_matrix", "not full_matrix and not network")
    assert check_workflow(_mutate(other_marker))
    def ignore_file(d):
        _suite_step(d)["run"] += " --ignore=tests/test_v056_matrix.py"
    assert check_workflow(_mutate(ignore_file))


def test_control_quick_output_unbound_or_marker_named_elsewhere():
    def m(d): d["jobs"]["classify"]["outputs"]["quick"] = "true"
    assert quick_lane_shape(_mutate(m))
    def m2(d): d["jobs"]["fast"]["steps"][-1]["run"] += ' -m "not full_matrix"'
    assert quick_lane_shape(_mutate(m2))


# ----------------------------------------------- tests inside the package

def _gated_test_roots():
    """Every path a test file may live under and still be run by the gate:
    pytest.ini's testpaths, plus each path argument a workflow `pytest` step
    names. Text read, because the workflow is what decides what CI runs."""
    ini = (ROOT / "pytest.ini").read_text(encoding="utf-8")
    block = ini.split("testpaths =", 1)[1].split("\n\n", 1)[0]
    roots = {ln.strip() for ln in block.splitlines() if ln.strip() and not ln.lstrip().startswith("#")}
    for run in _run_lines(_load()["jobs"]["fast"]) + _run_lines(_load()["jobs"]["integrity"]):
        for tok in shlex.split(run.replace("\\\n", " "), comments=True):
            tok = tok.split("::", 1)[0]
            if tok.startswith(("sunglasses/", "tests/", "gauntlet/")) or tok.endswith(".py"):
                roots.add(tok.rstrip("/"))
    return roots


def test_no_test_file_inside_the_package_is_outside_the_gate():
    """sunglasses/receipts/tests sat outside testpaths for weeks and five of its
    seven files could not even be imported (2026-10-21 to 2026-11-09). A test
    file under sunglasses/ that no workflow step and no testpath reaches is a
    test nobody runs: fail, and name it."""
    roots = _gated_test_roots()
    orphans = []
    for f in sorted((ROOT / "sunglasses").rglob("test_*.py")):
        rel = f.relative_to(ROOT).as_posix()
        if not any(rel == r or rel.startswith(r + "/") for r in roots):
            orphans.append(rel)
    assert orphans == [], (
        "test files under sunglasses/ that no gate path reaches (add their "
        f"directory to pytest.ini testpaths or to a workflow pytest step): {orphans}")


def test_the_orphan_check_would_fire(tmp_path):
    """The check above is only worth its name if a missing path makes it fail:
    drop the receipts step's path and the receipts files must read as orphans."""
    roots = {r for r in _gated_test_roots() if "receipts" not in r}
    rel = "sunglasses/receipts/tests/test_wire.py"
    assert (ROOT / rel).exists()
    assert not any(rel == r or rel.startswith(r + "/") for r in roots)


# ---------------------------------------------------------------------------
# The interpreter lane (2026-12-12). A pull request that changes code and nothing that
# decides how the package installs or is checked runs the full suite on 3.12 only; everything else keeps
# all six. Executed for real, like the quick lane above, with a control for each way it could quietly
# turn the six off.
# ---------------------------------------------------------------------------

ONE_PYTHON = '["3.12"]'
ALL_PYTHONS_JSON = '["3.9","3.10","3.11","3.12","3.13","3.14"]'


def _versions_step(doc):
    return [st for st in doc["jobs"]["classify"]["steps"] if st.get("id") == "versions"][0]


def _versions_repo(tmp_path):
    repo = tmp_path / "versionsrepo"
    repo.mkdir(parents=True)
    r = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()
    r("init", "-q", "-b", "main"); r("config", "user.email", "t@t"); r("config", "user.name", "t")
    (repo / "README.md").write_text("a\n"); r("add", "."); r("commit", "-q", "-m", "base")
    heads = {"base": r("rev-parse", "HEAD")}
    for tag, path in VERSIONS_ROWS.items():
        r("checkout", "-q", "-b", tag, heads["base"])
        try:
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            (repo / path).write_text("x\n")
        except OSError:
            continue                    # a file system that cannot hold this name (macOS refuses bytes that are not UTF-8)
        r("add", "."); r("commit", "-q", "-m", tag)
        heads[tag] = r("rev-parse", "HEAD")
    r("checkout", "-q", "-b", "mixed", heads["base"])
    for path in ("sunglasses/engine.py", "scripts/ci_classify.py"):
        (repo / path).parent.mkdir(parents=True, exist_ok=True); (repo / path).write_text("x\n")
    r("add", "."); r("commit", "-q", "-m", "mixed"); heads["mixed"] = r("rev-parse", "HEAD")
    # A guarded file moved to an unguarded path: with rename detection only the new path would show.
    r("checkout", "-q", "-b", "oldbase", heads["base"])
    (repo / "scripts").mkdir(exist_ok=True); (repo / "scripts" / "old_helper.py").write_text("print('helper body that stays the same')\n" * 8)
    (repo / "pytest.ini").write_text("[pytest]\naddopts = -q\n"); r("add", "."); r("commit", "-q", "-m", "oldbase"); heads["oldbase"] = r("rev-parse", "HEAD")
    r("checkout", "-q", "-b", "moved", heads["oldbase"])
    (repo / "sunglasses").mkdir(exist_ok=True); r("mv", "scripts/old_helper.py", "sunglasses/new_helper.py")
    r("commit", "-q", "-m", "moved"); heads["moved"] = r("rev-parse", "HEAD")
    r("checkout", "-q", "-b", "moved_ini", heads["oldbase"])
    (repo / "docs").mkdir(exist_ok=True); r("mv", "pytest.ini", "docs/pytest-notes.txt")
    r("commit", "-q", "-m", "moved_ini"); heads["moved_ini"] = r("rev-parse", "HEAD")
    return repo, heads


# One changed path per row. Code and tests and data and docs run on one interpreter; every path that decides how
# the package installs, runs or is checked keeps all six.
VERSIONS_ROWS = {
    "engine": "sunglasses/engine.py", "patterns": "sunglasses/patterns.py", "preprocessor": "sunglasses/preprocessor.py",
    "test": "tests/test_other.py", "docs": "docs/a.md", "stats": "stats/current.json",
    "workflow": ".github/workflows/pattern-integrity.yml", "other_workflow": ".github/workflows/release.yml",
    "script": "scripts/ci_classify.py", "setup": "setup.py", "pyproject": "pyproject.toml", "manifest": "MANIFEST.in",
    "requirements": "requirements-dev.txt", "ini": "pytest.ini", "shard": "tests/ci_shard.py",
    "gate": "tests/test_ci_gate.py", "conftest": "tests/conftest.py", "init": "sunglasses/__init__.py",
    # A conftest.py at any depth, the other packaging and tox files, and a requirements file or folder at any depth.
    "conftest_nested": "sunglasses/tests/conftest.py", "conftest_deep": "tests/sub/deeper/conftest.py", "conftest_root": "conftest.py",
    "setup_cfg": "setup.cfg", "tox": "tox.ini", "requirements_folder": "requirements/dev.txt",
    "requirements_folder_in": "requirements/base.in", "requirements_nested": "docs/requirements.txt",
    "requirements_dev_nested": "tests/requirements-test.txt",
    # Paths git prints inside double quotes with escapes unless the list is read NUL-separated.
    "workflow_nonascii": ".github/workflows/caf\u00e9.yml", "conftest_nonascii": "tests/\u00fcnicode/conftest.py",
    "workflow_quote": '.github/workflows/a"b.yml',
    "requirements_badbyte": "requirements-\udcff.txt",
}
VERSIONS_ONE = {"engine", "patterns", "preprocessor", "test", "docs", "stats", "mixed_code"}


def _run_versions(body, tmp_path, repo, event, base, head, tag):
    out = tmp_path / f"versions-out-{tag}"; out.write_text("")
    env = dict(os.environ, EVENT=event, BASE=base, HEAD=head, GITHUB_OUTPUT=str(out))
    cp = _run_script_file(body, env, cwd=repo, timeout=30)
    return cp.returncode, out.read_text().strip().splitlines()


def versions_behaviour_holds(doc, tmp_path) -> list[str]:
    body = _versions_step(doc)["run"]
    repo, h = _versions_repo(tmp_path)
    bad = []
    for tag in VERSIONS_ROWS:
        if tag not in h:
            continue
        want = ONE_PYTHON if tag in VERSIONS_ONE else ALL_PYTHONS_JSON
        rc, lines = _run_versions(body, tmp_path, repo, "pull_request", h["base"], h[tag], tag)
        if rc != 0 or lines != [f"pythons={want}"]:
            bad.append(f"{tag}: rc={rc} output={lines} (expected pythons={want})")
    # A change that touches code AND a guarded path keeps all six.
    rc, lines = _run_versions(body, tmp_path, repo, "pull_request", h["base"], h["mixed"], "mixed")
    if rc != 0 or lines != [f"pythons={ALL_PYTHONS_JSON}"]:
        bad.append(f"mixed: rc={rc} output={lines} (expected all six)")
    # A guarded file moved away to an unguarded path keeps all six: the old path shows in the change list.
    for tag in ("moved", "moved_ini"):
        rc, lines = _run_versions(body, tmp_path, repo, "pull_request", h["oldbase"], h[tag], tag)
        if rc != 0 or lines != [f"pythons={ALL_PYTHONS_JSON}"]:
            bad.append(f"{tag}: rc={rc} output={lines} (expected all six)")
    # Every event that is not a pull request runs all six, whatever it changed.
    for event in ("push", "schedule", "workflow_dispatch"):
        rc, lines = _run_versions(body, tmp_path, repo, event, h["base"], h["engine"], event)
        if rc != 0 or lines != [f"pythons={ALL_PYTHONS_JSON}"]:
            bad.append(f"{event}: rc={rc} output={lines} (expected all six)")
    # An unreadable change list is not a reason to run less.
    rc, lines = _run_versions(body, tmp_path, repo, "pull_request", "0" * 40, h["engine"], "badsha")
    if rc != 0 or lines != [f"pythons={ALL_PYTHONS_JSON}"]:
        bad.append(f"unreadable diff: rc={rc} output={lines} (expected all six)")
    return bad


def versions_lane_shape(doc) -> list[str]:
    p = []
    st = _versions_step(doc)
    if "if" in st or "continue-on-error" in st:
        p.append("versions step is conditional or failure tolerant")
    if (doc["jobs"]["integrity"].get("strategy") or {}).get("matrix", {}).get("python-version") != PYTHONS_AXIS:
        p.append("the integrity axis is not the classify output")
    # The one-interpreter list can only ever name an interpreter the matrix already names, and the release
    # gate counts twelve matrix legs, which a one-interpreter run can never reach.
    if ONE_PYTHON.strip('[]"') not in ALL_PYTHONS:
        p.append("the one-interpreter lane names an interpreter outside the matrix")
    return p


def test_the_interpreter_lane_is_wired_and_fails_closed(tmp_path):
    doc = _load()
    assert versions_lane_shape(doc) == []
    assert versions_behaviour_holds(doc, tmp_path) == []


def test_the_one_interpreter_run_cannot_certify_a_release():
    """scripts/require_release_certification.py wants twenty-four matrix legs; 3.12 alone is four."""
    cert = importlib.util.spec_from_file_location("rrc", ROOT / "scripts" / "require_release_certification.py")
    mod = importlib.util.module_from_spec(cert); cert.loader.exec_module(mod)
    one_run_legs = len([v for v in ("3.12",)]) * len(SHARD_AXIS)      # one interpreter, four parts
    assert one_run_legs < mod.REQUIRED_MATRIX_LEGS


def test_the_apt_step_moves_only_microsoft_only_source_files_aside(tmp_path):
    doc = _load()
    for jname in ("fast", "integrity"):
        block = _apt_block(_apt_step_run(doc["jobs"][jname]))
        src = tmp_path / jname / "sources.list.d"; src.mkdir(parents=True)
        (src / "microsoft-prod.list").write_text("deb [arch=amd64] https://packages.microsoft.com/ubuntu/24.04/prod noble main\n")
        (src / "azure-cli.sources").write_text("Types: deb\nURIs: https://packages.microsoft.com/repos/azure-cli/\n")
        (src / "ubuntu.sources").write_text("Types: deb\nURIs: http://azure.archive.ubuntu.com/ubuntu/\n")
        (src / "mixed.sources").write_text("URIs: http://archive.ubuntu.com/ubuntu/\nURIs: https://packages.microsoft.com/x\n")
        (src / "other.list").write_text("deb https://example.org/apt stable main\n")
        script = tmp_path / f"{jname}.sh"
        script.write_text("set -e\nsudo() { \"$@\"; }\n" + block)
        env = {**os.environ, "APT_SOURCES_DIR": str(src), "RUNNER_TEMP": str(tmp_path / jname / "tmp")}
        (tmp_path / jname / "tmp").mkdir()
        done = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stderr
        assert sorted(f.name for f in src.iterdir()) == ["mixed.sources", "other.list", "ubuntu.sources"]
        aside = tmp_path / jname / "tmp" / "apt-sources-aside"
        assert sorted(f.name for f in aside.iterdir()) == ["azure-cli.sources", "microsoft-prod.list"]


def test_control_the_apt_step_loses_the_microsoft_block():
    for jname in ("fast", "integrity"):
        def m(d, j=jname):
            for s in d["jobs"][j]["steps"]:
                if s.get("name") == APT_STEP_NAME:
                    s["run"] = s["run"].replace(APT_BEGIN, "# removed")
        assert check_workflow(_mutate(m))


def test_control_the_microsoft_block_runs_after_the_first_update():
    def m(d):
        for s in d["jobs"]["integrity"]["steps"]:
            if s.get("name") == APT_STEP_NAME:
                b = s["run"].split(APT_BEGIN, 1)[1].split(APT_END, 1)[0]
                s["run"] = s["run"].replace(APT_BEGIN + b + APT_END, "").replace("exit 1", "apt-get update\n          " + APT_BEGIN + b + APT_END + "\n          exit 1")
    assert check_workflow(_mutate(m))


def test_control_interpreter_lane_guard_narrowed(tmp_path):
    needles = ("\\.github/|", "scripts/|", "setup\\.py|", "setup\\.cfg|", "tox\\.ini|", "pyproject\\.toml|", "MANIFEST\\.in|", "pytest\\.ini|",
               "tests/(ci_shard|test_ci_gate)\\.py|", "sunglasses/__init__\\.py", "|(^|/)(conftest\\.py|requirements[^/]*\\.txt)$",
               "|(^|/)requirements[^/]*/")
    for k, needle in enumerate(needles):
        def m(d, needle=needle):
            st = _versions_step(d)
            assert needle in st["run"], needle
            st["run"] = st["run"].replace(needle, "", 1)
        assert versions_behaviour_holds(_mutate(m), tmp_path / f"n{k}"), f"dropping {needle!r} from the guard was not seen"


def _fs_holds_bad_byte_names(tmp_path):
    try:
        (tmp_path / "requirements-\udcff.txt").write_text("x\n")
        return True
    except OSError:
        return False


def test_control_the_guard_reads_in_the_c_locale(tmp_path):
    """A name holding a byte that is not valid UTF-8 must still match the bracket in the pattern (a UTF-8 grep skips it)."""
    if not _fs_holds_bad_byte_names(tmp_path):
        pytest.skip("this file system cannot hold a name that is not valid UTF-8")
    def m(d):
        for st in (_versions_step(d), _lane_step(d)):
            assert "LC_ALL=C grep" in st["run"]
            st["run"] = st["run"].replace("LC_ALL=C grep", "grep")
    bad = versions_behaviour_holds(_mutate(m), tmp_path / "v")
    assert bad, "the guard read in a UTF-8 locale was not seen"


def test_control_quick_lane_reads_paths_unquoted(tmp_path):
    def m(d):
        st = _lane_step(d)
        assert "git diff -z " in st["run"]
        st["run"] = st["run"].replace("git diff -z ", "git diff ", 1).replace(" | tr '\\0' '\\n'; exit \"${PIPESTATUS[0]}\"", "", 1)
    assert lane_behaviour_holds(_mutate(m), tmp_path), "a quoted path reading as the quick lane was not seen"


def test_control_interpreter_lane_reads_paths_unquoted(tmp_path):
    def m(d):
        st = _versions_step(d)
        assert "git diff -z " in st["run"]
        st["run"] = st["run"].replace("git diff -z ", "git diff ", 1).replace(" | tr '\\0' '\\n'; exit \"${PIPESTATUS[0]}\"", "", 1)
    assert versions_behaviour_holds(_mutate(m), tmp_path), "a quoted path reading as one interpreter was not seen"


def test_control_interpreter_lane_reads_renames(tmp_path):
    def m(d):
        st = _versions_step(d)
        assert "--no-renames " in st["run"]
        st["run"] = st["run"].replace("--no-renames ", "", 1)
    assert versions_behaviour_holds(_mutate(m), tmp_path), "a guarded file moved away reading as one interpreter was not seen"


def test_control_interpreter_lane_on_for_every_event(tmp_path):
    def m(d):
        st = _versions_step(d)
        st["run"] = st["run"].replace('[ "$EVENT" = "pull_request" ] && ', "")
    assert versions_behaviour_holds(_mutate(m), tmp_path), "one interpreter on a push was not seen"


def test_control_interpreter_lane_fails_open_on_grep_error(tmp_path):
    def broken(d):
        st = _versions_step(d)
        st["run"] = st["run"].replace("^(\\.github/", "^((\\.github/")   # unbalanced regex, grep exits 2
    assert versions_behaviour_holds(_mutate(broken), tmp_path), "a broken guard that fails open was not seen"


def test_control_interpreter_lane_always_one(tmp_path):
    def m(d):
        st = _versions_step(d)
        st["run"] = st["run"].replace('if [ "$rc" = "1" ]; then', "if true; then")
    assert versions_behaviour_holds(_mutate(m), tmp_path), "an always-one lane was not seen"


def test_control_interpreter_lane_output_unbound_or_axis_literal():
    def m(d): d["jobs"]["classify"]["outputs"].pop("pythons")
    assert check_workflow(_mutate(m)), "an unbound pythons output was not seen"
    def m2(d): d["jobs"]["integrity"]["strategy"]["matrix"]["python-version"] = ["3.12"]
    assert check_workflow(_mutate(m2)), "a literal one-interpreter axis was not seen"
    def m3(d): d["jobs"]["integrity"]["strategy"]["matrix"]["python-version"] = ALL_PYTHONS
    assert check_workflow(_mutate(m3)), "a literal six-interpreter axis (detached from classify) was not seen"
