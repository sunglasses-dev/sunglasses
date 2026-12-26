"""Guards for release.yml, in the shape test_ci_gate.py already uses.

The workflow is loaded as YAML and checked SEMANTICALLY, and `check_release()`
returns a list of problems so the same checker can be run against mutated
documents. Every rule below has a negative control that must trip it, because a
guard nobody has seen fail is a guard that has never been tested.

The rule this file was written for: THE ATTACH JOB MUST NOT DEPEND ON THE
PUBLISH JOB.

`release-assets` uploads the SBOM and SHA256SUMS to the GitHub Release. Those
describe the BUILT artifacts and have nothing to do with PyPI. With
`needs: [pypi, sbom]`, a publish that fails or is skipped, which is exactly
what happens when a version is already on PyPI, takes the evidence down with
it: the tag gets a Release with no SBOM and no checksums, and the one thing
anybody would use to verify the release is missing because an unrelated step
did not run. The provenance of a build must not be contingent on its
distribution.
"""
from __future__ import annotations

import copy
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WF = ROOT / ".github" / "workflows" / "release.yml"

ATTACH = "release-assets"
PUBLISH = "pypi"
PINNED = re.compile(r"^[^@]+@[0-9a-f]{40}$")


def load():
    return yaml.safe_load(WF.read_text())


def check_release(doc):
    """Every problem found, as strings. Empty means the workflow is sound."""
    problems = []
    jobs = (doc or {}).get("jobs") or {}

    attach = jobs.get(ATTACH)
    if not isinstance(attach, dict):
        return [f"{ATTACH} job is missing"]

    needs = attach.get("needs") or []
    needs = [needs] if isinstance(needs, str) else list(needs)
    if PUBLISH in needs:
        problems.append(
            f"{ATTACH} depends on {PUBLISH}: a failed or skipped publish would "
            f"leave the Release with no SBOM and no checksums")
    for required in ("build", "sbom"):
        if required not in needs:
            problems.append(f"{ATTACH} must need {required}")

    # Every action pinned to a full commit sha. A moving tag is a third party
    # deciding what runs inside a job that holds contents:write.
    for name, job in jobs.items():
        for step in (job or {}).get("steps") or []:
            uses = (step or {}).get("uses")
            if uses and not PINNED.match(uses):
                problems.append(f"{name} uses an unpinned action: {uses}")

    # The wheel must be reproducible from the tagged commit: the Build step
    # exports SOURCE_DATE_EPOCH, taken from that commit, before it builds.
    build = jobs.get("build") or {}
    run = next((s.get("run", "") for s in build.get("steps") or []
                if (s or {}).get("name") == "Build"), None)
    if run is None:
        problems.append("build job has no step named Build")
    else:
        export = re.search(r"^\s*export SOURCE_DATE_EPOCH\b", run, re.M)
        assign = re.search(r"SOURCE_DATE_EPOCH=.*git log -1 --format=%ct", run)
        built = re.search(r"-m build\b", run)
        if not (export and assign):
            problems.append("Build does not export SOURCE_DATE_EPOCH from the tagged commit time")
        elif not built or built.start() < export.start():
            problems.append("Build runs the build before it exports SOURCE_DATE_EPOCH")
        # The sdist ignores SOURCE_DATE_EPOCH, so it is repacked after the build, and the
        # wheel's sha256 is taken before and checked after to prove the repack left it alone.
        repack = re.search(r"scripts/repack_sdist\.sh", run)
        if not repack:
            problems.append("Build does not repack the sdist with scripts/repack_sdist.sh")
        elif built and repack.start() < built.start():
            problems.append("Build repacks the sdist before it builds it")
        else:
            record = re.search(r"sha256sum (?!-c)", run)
            verify = re.search(r"sha256sum -c", run)
            if not (record and record.start() < repack.start()):
                problems.append("Build does not record the wheel sha256 before the repack")
            if not (verify and verify.start() > repack.start()):
                problems.append("Build does not check the wheel sha256 after the repack")
    problems += check_postcondition(doc)
    problems += check_stats(doc)
    problems += check_registry(doc)
    problems += check_image(doc)
    return problems


# ── the workflow as it stands ────────────────────────────────────────────

def test_the_release_workflow_has_no_problems():
    assert check_release(load()) == []


def test_the_attach_job_does_not_need_the_publish_job():
    """Stated on its own as well as inside the checker, because this is the
    rule the file exists for and it should fail by name."""
    attach = load()["jobs"][ATTACH]
    needs = attach["needs"]
    assert PUBLISH not in needs
    assert set(needs) >= {"build", "sbom"}


def test_the_publish_job_still_gates_on_what_it_should():
    """The positive control. Loosening the attach job must not loosen the
    thing that actually uploads to PyPI."""
    needs = load()["jobs"][PUBLISH]["needs"]
    assert set(needs) >= {"build", "sbom", "provenance"}


# ── negative controls: every rule has to be reachable ────────────────────

def test_the_checker_catches_an_attach_job_that_needs_publish():
    doc = load()
    doc["jobs"][ATTACH]["needs"] = [PUBLISH, "sbom"]
    problems = check_release(doc)
    assert any(PUBLISH in p and ATTACH in p for p in problems)


def test_the_checker_catches_a_missing_build_dependency():
    doc = load()
    doc["jobs"][ATTACH]["needs"] = ["sbom"]
    assert any("must need build" in p for p in check_release(doc))


def test_the_checker_catches_an_unpinned_action():
    doc = load()
    doc["jobs"][ATTACH]["steps"][0]["uses"] = "actions/download-artifact@v8"
    assert any("unpinned" in p for p in check_release(doc))


def test_the_checker_catches_a_missing_attach_job():
    doc = load()
    del doc["jobs"][ATTACH]
    assert check_release(doc) == [f"{ATTACH} job is missing"]


def test_the_unmutated_document_is_the_control_for_all_of_them():
    """Without this, every negative control above passes against a checker
    that reports a problem for any input at all."""
    assert check_release(copy.deepcopy(load())) == []


# ── reproducible wheel: SOURCE_DATE_EPOCH ────────────────────────────────

def _build_run(doc):
    return next(s for s in doc["jobs"]["build"]["steps"] if s.get("name") == "Build")


def test_the_build_step_pins_the_wheel_timestamp_to_the_tagged_commit():
    run = _build_run(load())["run"]
    assert "SOURCE_DATE_EPOCH=\"$(git log -1 --format=%ct)\"" in run
    assert run.index("export SOURCE_DATE_EPOCH") < run.index("-m build")


def test_the_checker_catches_a_build_without_source_date_epoch():
    doc = load()
    step = _build_run(doc)
    step["run"] = "\n".join(l for l in step["run"].splitlines() if "SOURCE_DATE_EPOCH" not in l)
    assert any("SOURCE_DATE_EPOCH" in p for p in check_release(doc))


def test_the_checker_catches_the_export_after_the_build():
    doc = load()
    step = _build_run(doc)
    lines = step["run"].splitlines()
    kept = [l for l in lines if "export SOURCE_DATE_EPOCH" not in l]
    step["run"] = "\n".join(kept + ["export SOURCE_DATE_EPOCH"])
    assert any("before it exports" in p for p in check_release(doc))


def test_the_checker_catches_a_missing_build_step():
    doc = load()
    _build_run(doc)["name"] = "Compile"
    assert any("no step named Build" in p for p in check_release(doc))



# ── reproducible sdist: the repack after the build ───────────────────────
# setuptools ignores SOURCE_DATE_EPOCH for the sdist, so the Build step repacks it
# with scripts/repack_sdist.sh, and proves the wheel did not move while doing it.

def test_the_build_step_repacks_the_sdist_after_the_build():
    run = _build_run(load())["run"]
    assert "scripts/repack_sdist.sh" in run
    assert run.index("-m build") < run.index("scripts/repack_sdist.sh")


def test_the_build_step_proves_the_wheel_is_unchanged_by_the_repack():
    run = _build_run(load())["run"]
    assert run.index("sha256sum") < run.index("scripts/repack_sdist.sh") < run.index("sha256sum -c")


def test_the_checker_catches_a_build_without_the_repack():
    doc = load()
    step = _build_run(doc)
    step["run"] = "\n".join(l for l in step["run"].splitlines() if "repack_sdist" not in l)
    assert any("repack" in p for p in check_release(doc))


def test_the_checker_catches_the_repack_before_the_build():
    doc = load()
    step = _build_run(doc)
    lines = step["run"].splitlines()
    rep = [l for l in lines if "repack_sdist" in l]
    rest = [l for l in lines if "repack_sdist" not in l]
    step["run"] = "\n".join(rep + rest)
    assert any("repack" in p and "before" in p for p in check_release(doc))


def test_the_checker_catches_a_repack_with_no_wheel_check():
    doc = load()
    step = _build_run(doc)
    step["run"] = "\n".join(l for l in step["run"].splitlines() if "sha256sum" not in l)
    assert any("wheel" in p and "sha256" in p for p in check_release(doc))


def test_the_checker_catches_a_wheel_check_that_runs_before_the_repack():
    doc = load()
    step = _build_run(doc)
    lines = step["run"].splitlines()
    kept = [l for l in lines if "sha256sum -c" not in l]
    chk = [l for l in lines if "sha256sum -c" in l]
    i = next(i for i, l in enumerate(kept) if "repack_sdist" in l)
    step["run"] = "\n".join(kept[:i] + chk + kept[i:])
    assert any("wheel" in p and "after" in p for p in check_release(doc))


# ── the postcondition job: PyPI holds what the tag builds ────────────────
# After the upload, scripts/release_postcondition.sh compares what PyPI serves with a fresh
# build of the tag, by content. The job only reads: it never uploads again, yanks, or deletes.
# A failure turns the run red and that is all it does.

POST = "postcondition"
SCRIPT_NAME = "scripts/release_postcondition.sh"


def _post_steps(doc):
    return ((doc.get("jobs") or {}).get(POST) or {}).get("steps") or []


def _post_run(doc):
    return next((s.get("run", "") for s in _post_steps(doc) if SCRIPT_NAME in (s.get("run") or "")), None)


def check_postcondition(doc):
    problems = []
    jobs = (doc or {}).get("jobs") or {}
    job = jobs.get(POST)
    if not isinstance(job, dict):
        return [f"{POST} job is missing"]

    needs = job.get("needs") or []
    needs = [needs] if isinstance(needs, str) else list(needs)
    if PUBLISH not in needs:
        problems.append(f"{POST} must need {PUBLISH}: it checks what the upload left on PyPI")

    cond = str(job.get("if") or "")
    if re.search(r"always\(\)|failure\(\)|cancelled\(\)", cond):
        problems.append(f"{POST} runs after a failed publish: its `if` is `{cond}`")
    if job.get("continue-on-error") is True or any((s or {}).get("continue-on-error") is True for s in job.get("steps") or []):
        problems.append(f"{POST} can fail without turning the run red (continue-on-error)")

    for other in (ATTACH, PUBLISH, "build", "sbom", "provenance"):
        n = (jobs.get(other) or {}).get("needs") or []
        n = [n] if isinstance(n, str) else list(n)
        if POST in n:
            problems.append(f"{other} depends on {POST}: evidence and uploads must not be contingent on the check")

    run = _post_run(doc)
    if run is None:
        problems.append(f"{POST} never runs {SCRIPT_NAME}")
    else:
        if not re.search(r'release_postcondition\.sh\s+"\$VERSION"', run) or "GITHUB_REF_NAME#v" not in run:
            problems.append(f"{POST} does not pass the release version (the tag without its v) to the script")
        if not (re.search(r"\bwhile\b", run) and re.search(r"\bsleep\b", run)):
            problems.append(f"{POST} has no retry loop for PyPI propagation")
        m = re.search(r"POSTCONDITION_WAIT:-(\d+)", run)
        if not m or int(m.group(1)) != 300:
            problems.append(f"{POST} must wait at most 300 seconds for PyPI, found {m.group(1) if m else 'no limit'}")

    forbidden = (r"twine\s+upload", r"gh release (delete|edit)", r"gh api .*DELETE", r"\byank\b",
                 r"git push", r"git tag -d", r"pypa/gh-action-pypi-publish")
    for s in job.get("steps") or []:
        text = f"{(s or {}).get('run', '')} {(s or {}).get('uses', '')}"
        for pat in forbidden:
            if re.search(pat, text):
                problems.append(f"{POST} must only read, but a step matches `{pat}`")
    if (job.get("permissions") or {}).get("contents") not in ("read", None) or "id-token" in (job.get("permissions") or {}):
        problems.append(f"{POST} needs read access only")
    return problems


def _wf_post(doc=None):
    return doc if doc is not None else load()


def test_the_workflow_has_a_sound_postcondition_job():
    assert check_postcondition(load()) == []


def test_the_postcondition_job_needs_the_publish_job():
    assert PUBLISH in load()["jobs"][POST]["needs"]


def test_the_postcondition_job_is_in_check_release_too():
    """check_release() is the one checker the rest of the file calls, so it carries these rules."""
    doc = load()
    del doc["jobs"][POST]
    assert any(POST in p for p in check_release(doc))


def test_check_release_still_passes_the_whole_workflow():
    assert check_release(load()) == []


def test_the_attach_job_still_does_not_wait_for_the_postcondition():
    assert POST not in load()["jobs"][ATTACH]["needs"]


# negative controls, one per rule

def _mut(fn):
    doc = copy.deepcopy(load())
    fn(doc)
    return doc


def test_the_checker_catches_a_missing_postcondition_job():
    assert check_postcondition(_mut(lambda d: d["jobs"].pop(POST))) == [f"{POST} job is missing"]


def test_the_checker_catches_a_postcondition_that_does_not_need_publish():
    doc = _mut(lambda d: d["jobs"][POST].update(needs=["build"]))
    assert any("must need" in p for p in check_postcondition(doc))


def test_the_checker_catches_a_postcondition_that_runs_after_a_failed_publish():
    doc = _mut(lambda d: d["jobs"][POST].update({"if": "${{ always() }}"}))
    assert any("failed publish" in p for p in check_postcondition(doc))


def test_the_checker_catches_continue_on_error_on_the_job():
    doc = _mut(lambda d: d["jobs"][POST].update({"continue-on-error": True}))
    assert any("continue-on-error" in p for p in check_postcondition(doc))


def test_the_checker_catches_continue_on_error_on_the_step():
    def f(d):
        next(s for s in d["jobs"][POST]["steps"] if SCRIPT_NAME in (s.get("run") or ""))["continue-on-error"] = True
    assert any("continue-on-error" in p for p in check_postcondition(_mut(f)))


def test_the_checker_catches_the_attach_job_waiting_for_the_postcondition():
    doc = _mut(lambda d: d["jobs"][ATTACH].update(needs=["build", "sbom", POST]))
    assert any(f"{ATTACH} depends on {POST}" in p for p in check_postcondition(doc))


def test_the_checker_catches_a_postcondition_that_never_runs_the_script():
    def f(d):
        s = next(s for s in d["jobs"][POST]["steps"] if SCRIPT_NAME in (s.get("run") or ""))
        s["run"] = "echo checked"
    assert any("never runs" in p for p in check_postcondition(_mut(f)))


def test_the_checker_catches_a_postcondition_that_passes_no_version():
    def f(d):
        s = next(s for s in d["jobs"][POST]["steps"] if SCRIPT_NAME in (s.get("run") or ""))
        s["run"] = s["run"].replace('release_postcondition.sh "$VERSION"', "release_postcondition.sh")
    assert any("does not pass the release version" in p for p in check_postcondition(_mut(f)))


def test_the_checker_catches_a_postcondition_without_a_retry_loop():
    def f(d):
        s = next(s for s in d["jobs"][POST]["steps"] if SCRIPT_NAME in (s.get("run") or ""))
        s["run"] = "VERSION=\"${GITHUB_REF_NAME#v}\"\nbash scripts/release_postcondition.sh \"$VERSION\"\n"
    assert any("no retry loop" in p for p in check_postcondition(_mut(f)))


def test_the_checker_catches_a_wait_longer_than_five_minutes():
    def f(d):
        s = next(s for s in d["jobs"][POST]["steps"] if SCRIPT_NAME in (s.get("run") or ""))
        s["run"] = s["run"].replace("POSTCONDITION_WAIT:-300", "POSTCONDITION_WAIT:-900")
    assert any("at most 300" in p for p in check_postcondition(_mut(f)))


@pytest.mark.parametrize("line", [
    "twine upload dist/*", "gh release delete v1.2.3 -y", "pip install yank && yank sunglasses",
    "git push origin :refs/tags/v1.2.3", "git tag -d v1.2.3",
])
def test_the_checker_catches_a_step_that_writes_back(line):
    def f(d):
        d["jobs"][POST]["steps"].append({"name": "undo", "run": line})
    assert any("must only read" in p for p in check_postcondition(_mut(f))), line


def test_the_checker_catches_the_publish_action_inside_the_postcondition():
    def f(d):
        d["jobs"][POST]["steps"].append({"uses": "pypa/gh-action-pypi-publish@" + "a" * 40})
    assert any("must only read" in p for p in check_postcondition(_mut(f)))


def test_the_checker_catches_write_permissions():
    doc = _mut(lambda d: d["jobs"][POST].update(permissions={"contents": "write"}))
    assert any("read access only" in p for p in check_postcondition(doc))


def test_the_postcondition_job_uses_only_pinned_actions():
    uses = [s["uses"] for s in load()["jobs"][POST]["steps"] if s.get("uses")]
    assert uses and all(PINNED.match(u) for u in uses), uses


# the retry loop, executed: the step's own run block against a stub of the script

def _run_block():
    return _post_run(load())


def _run_loop(tmp_path, codes, wait="2", pause="1"):
    """Run the step's script with a stub release_postcondition.sh that exits with each of
    `codes` in turn (the last one repeats). Returns (rc, attempts, args seen)."""
    (tmp_path / "scripts").mkdir(exist_ok=True)
    counter, args = tmp_path / "n", tmp_path / "args"
    counter.write_text("0")
    stub = tmp_path / "scripts" / "release_postcondition.sh"
    stub.write_text(
        '#!/usr/bin/env bash\n'
        f'n=$(cat "{counter}"); n=$((n+1)); echo $n > "{counter}"\n'
        f'echo "$@" >> "{args}"\n'
        f'codes=({" ".join(str(c) for c in codes)})\n'
        'i=$((n-1)); [ "$i" -lt "${#codes[@]}" ] || i=$((${#codes[@]}-1))\n'
        'exit "${codes[$i]}"\n')
    env = {"PATH": __import__("os").environ["PATH"], "GITHUB_REF_NAME": "v1.2.3",
           "POSTCONDITION_WAIT": wait, "POSTCONDITION_PAUSE": pause}
    import subprocess
    r = subprocess.run(["bash", "-e", "-c", _run_block()], cwd=tmp_path, env=env,
                       capture_output=True, text=True, timeout=60)
    return r, int(counter.read_text()), args.read_text().split() if args.exists() else []


def test_the_loop_passes_on_the_first_success(tmp_path):
    r, n, args = _run_loop(tmp_path, [0])
    assert r.returncode == 0 and n == 1, (r.stdout, r.stderr)
    assert args == ["1.2.3"], "the script gets the version without the v"


def test_the_loop_fails_at_once_on_a_content_difference(tmp_path):
    r, n, _ = _run_loop(tmp_path, [1])
    assert r.returncode != 0 and n == 1, (n, r.stdout, r.stderr)


def test_the_loop_retries_while_the_script_cannot_measure_then_passes(tmp_path):
    r, n, _ = _run_loop(tmp_path, [2, 2, 0], wait="30", pause="1")
    assert r.returncode == 0 and n == 3, (n, r.stdout, r.stderr)


def test_the_loop_gives_up_with_a_failure_when_pypi_never_answers(tmp_path):
    r, n, _ = _run_loop(tmp_path, [2], wait="2", pause="1")
    assert r.returncode != 0, (r.stdout, r.stderr)
    assert 2 <= n <= 4, f"{n} attempts for a 2 second budget"


def test_the_loop_stops_retrying_when_a_retry_turns_into_a_content_difference(tmp_path):
    r, n, _ = _run_loop(tmp_path, [2, 1, 0], wait="30", pause="1")
    assert r.returncode != 0 and n == 2, (n, r.stdout, r.stderr)


# ── the stats job: the one pull request an upload from this workflow owes ─
# A workflow upload never writes stats/current.json `last_updated`, so the stats job runs
# scripts/stats_last_updated.py after the upload and opens a pull request with the two-line
# fix. It may push ONE new branch and open ONE pull request. It never merges, never pushes to
# main, never forces, and nothing waits for it. The JOB carries continue-on-error so a stats
# problem cannot turn the release run red (the release chain reads the run's conclusion and
# would read a good upload as a failed release); no STEP may carry it, so the job itself still
# fails visibly with an ::error:: annotation.

STATS = "stats"
STATS_SCRIPT = "scripts/stats_last_updated.py"
STATS_FORBIDDEN = (r"gh pr merge", r"--admin", r"--force", r"--force-with-lease", r"git push\s+(-\w+\s+)*\S+\s+\+",
                   r"git push[^\n]*\b(main|HEAD:main|refs/heads/main)\b", r"twine\s+upload",
                   r"gh release", r"pypa/gh-action-pypi-publish", r"git tag", r"\byank\b",
                   r"claude|anthropic|co-authored|generated with")


def _stats_steps(doc):
    return ((doc.get("jobs") or {}).get(STATS) or {}).get("steps") or []


def _stats_run(doc, needle):
    return next((s.get("run", "") for s in _stats_steps(doc) if needle in (s.get("run") or "")), None)


def check_stats(doc):
    problems = []
    jobs = (doc or {}).get("jobs") or {}
    job = jobs.get(STATS)
    if not isinstance(job, dict):
        return [f"{STATS} job is missing"]

    needs = job.get("needs") or []
    needs = [needs] if isinstance(needs, str) else list(needs)
    if PUBLISH not in needs:
        problems.append(f"{STATS} must need {PUBLISH}: it stamps the time PyPI recorded for the upload")
    cond = str(job.get("if") or "")
    if re.search(r"always\(\)|failure\(\)|cancelled\(\)", cond):
        problems.append(f"{STATS} runs after a failed publish: its `if` is `{cond}`")
    if job.get("continue-on-error") is not True:
        problems.append(f"{STATS} must set continue-on-error: true on the job, or a stats failure turns a good release run red")
    if any((s or {}).get("continue-on-error") is True for s in job.get("steps") or []):
        problems.append(f"{STATS} has a step with continue-on-error: the job must fail visibly, not hide the failure inside a green job")

    for other, spec in jobs.items():
        n = (spec or {}).get("needs") or []
        n = [n] if isinstance(n, str) else list(n)
        if STATS in n:
            problems.append(f"{other} depends on {STATS}: the upload and the evidence must not wait for a stats pull request")

    # The write permissions belong to this job and release-assets, nowhere else.
    perms = job.get("permissions") or {}
    if perms.get("contents") != "write" or perms.get("pull-requests") != "write":
        problems.append(f"{STATS} needs contents: write and pull-requests: write, and nothing else wider")
    if set(perms) - {"contents", "pull-requests"}:
        problems.append(f"{STATS} asks for more than contents and pull-requests: {sorted(set(perms) - {'contents', 'pull-requests'})}")
    if (doc.get("permissions") or "read-all") != "read-all":
        problems.append("the workflow-level permissions must stay read-all")
    for other, spec in jobs.items():
        p = (spec or {}).get("permissions") or {}
        if other != STATS and p.get("pull-requests") == "write":
            problems.append(f"{other} has pull-requests: write, which only {STATS} needs")
        if other not in (STATS, ATTACH) and p.get("contents") == "write":
            problems.append(f"{other} has contents: write, which only {STATS} and {ATTACH} need")

    checkout = next((s for s in job.get("steps") or [] if "actions/checkout@" in str((s or {}).get("uses", ""))), None)
    if not checkout or (checkout.get("with") or {}).get("ref") != "main":
        problems.append(f"{STATS} must check out main, so the pull request holds only the stats change")

    stamp = _stats_run(doc, STATS_SCRIPT)
    if stamp is None:
        problems.append(f"{STATS} never runs {STATS_SCRIPT}")
    else:
        if not re.search(r'stats_last_updated\.py\s+"\$VERSION"', stamp) or "GITHUB_REF_NAME#v" not in stamp:
            problems.append(f"{STATS} does not pass the release version (the tag without its v) to the script")
        if not re.search(r"\b3\)", stamp) or "changed=false" not in stamp:
            problems.append(f"{STATS} does not treat exit 3 (already stamped) as nothing to do")
        if not re.search(r"\*\)[^\n]*exit 1", stamp):
            problems.append(f"{STATS} does not fail on a refusal from the script")
        if not re.search(r"\*\)[^\n]*::error::", stamp):
            problems.append(f"{STATS} does not annotate a refusal from the script with ::error::")

    pr = _stats_run(doc, "gh pr create")
    if pr is None:
        problems.append(f"{STATS} never opens a pull request")
    else:
        if 'BRANCH="stats/' not in pr or 'HEAD:refs/heads/$BRANCH' not in pr:
            problems.append(f"{STATS} must push only to its own stats/<version>-last-updated branch")
        if "ls-remote" not in pr:
            problems.append(f"{STATS} does not check whether the branch already exists before pushing")
        if "--base main" not in pr:
            problems.append(f"{STATS} must open the pull request against main")
        if not re.search(r"::error::[^\n]*unexpected change", pr):
            problems.append(f"{STATS} does not annotate an unexpected change with ::error::")
        if "git diff --name-only" not in pr or "HEAD:stats/current.json" not in pr or "rest(old) != rest(new)" not in pr:
            problems.append(f"{STATS} does not confine the change to the top-level last_updated fields of stats/current.json")
        if "263686995+azrollin@users.noreply.github.com" not in pr:
            problems.append(f"{STATS} commits under the wrong identity")

    for s in job.get("steps") or []:
        text = f"{(s or {}).get('run', '')} {(s or {}).get('uses', '')}"
        for pat in STATS_FORBIDDEN:
            if re.search(pat, text, re.I):
                problems.append(f"{STATS} must only open a pull request, but a step matches `{pat}`")
    return problems


def test_the_workflow_has_a_sound_stats_job():
    assert check_stats(load()) == []


def test_the_stats_job_comes_after_the_upload_and_nothing_waits_for_it():
    jobs = load()["jobs"]
    assert jobs[STATS]["needs"] == PUBLISH
    assert not [j for j, spec in jobs.items() if STATS in ([spec.get("needs")] if isinstance(spec.get("needs"), str) else spec.get("needs") or [])]


def test_the_write_permissions_are_scoped_to_the_stats_job():
    doc = load()
    assert doc["permissions"] == "read-all"
    assert doc["jobs"][STATS]["permissions"] == {"contents": "write", "pull-requests": "write"}
    assert [j for j, s in doc["jobs"].items() if (s.get("permissions") or {}).get("pull-requests") == "write"] == [STATS]


def test_the_stats_job_cannot_turn_the_release_run_red():
    """The release chain reads the run's conclusion, so the job may not decide it."""
    doc = load()
    assert doc["jobs"][STATS]["continue-on-error"] is True
    assert not [s for s in doc["jobs"][STATS]["steps"] if "continue-on-error" in s]
    # only the three side jobs (the stats pull request, the registry entry, the container image) may fail without turning the run red
    assert "continue-on-error" not in {k for j, spec in doc["jobs"].items() if j not in (STATS, REGISTRY, "image") for k in spec}


def test_the_stats_job_uses_only_pinned_actions():
    uses = [s["uses"] for s in load()["jobs"][STATS]["steps"] if s.get("uses")]
    assert uses and all(PINNED.match(u) for u in uses), uses


def test_the_stats_job_is_in_check_release_too():
    doc = load()
    del doc["jobs"][STATS]
    assert any(STATS in p for p in check_release(doc))


def test_check_stats_negative_controls():
    def broken(fn):
        return check_stats(_mut(fn))

    assert broken(lambda d: d["jobs"].pop(STATS)) == [f"{STATS} job is missing"]
    assert any("must need" in p for p in broken(lambda d: d["jobs"][STATS].update(needs=["build"])))
    assert any("failed publish" in p for p in broken(lambda d: d["jobs"][STATS].update({"if": "always()"})))
    assert any("must set continue-on-error" in p for p in broken(lambda d: d["jobs"][STATS].pop("continue-on-error")))
    assert any("must set continue-on-error" in p for p in broken(lambda d: d["jobs"][STATS].update({"continue-on-error": False})))
    assert any("a step with continue-on-error" in p for p in broken(
        lambda d: d["jobs"][STATS]["steps"][2].update({"continue-on-error": True})))
    assert any("::error::" in p for p in broken(
        lambda d: [s.update(run=s["run"].replace("::error::", "")) for s in d["jobs"][STATS]["steps"] if STATS_SCRIPT in (s.get("run") or "")]))
    assert any("::error::" in p for p in broken(
        lambda d: [s.update(run=s["run"].replace("::error::REFUSED", "REFUSED")) for s in d["jobs"][STATS]["steps"] if "gh pr create" in (s.get("run") or "")]))
    assert any(f"{ATTACH} depends on {STATS}" in p for p in broken(
        lambda d: d["jobs"][ATTACH].update(needs=["build", "sbom", STATS])))
    assert any("asks for more" in p for p in broken(lambda d: d["jobs"][STATS]["permissions"].update({"id-token": "write"})))
    assert any("only stats needs" in p.replace(STATS, "stats") or "only" in p for p in broken(
        lambda d: d["jobs"][POST].update(permissions={"contents": "read", "pull-requests": "write"})))
    assert any("has contents: write" in p for p in broken(lambda d: d["jobs"]["build"].update(permissions={"contents": "write"})))
    assert any("read-all" in p for p in broken(lambda d: d.update(permissions="write-all")))
    assert any("must check out main" in p for p in broken(
        lambda d: d["jobs"][STATS]["steps"][0]["with"].update(ref="${{ github.sha }}")))
    assert any("never runs" in p for p in broken(
        lambda d: [s.update(run="echo") for s in d["jobs"][STATS]["steps"] if STATS_SCRIPT in (s.get("run") or "")]))
    assert any("exit 3" in p for p in broken(
        lambda d: [s.update(run=s["run"].replace("changed=false", "changed=true")) for s in d["jobs"][STATS]["steps"] if STATS_SCRIPT in (s.get("run") or "")]))
    assert any("does not fail on a refusal" in p for p in broken(
        lambda d: [s.update(run=s["run"].replace("exit 1", "exit 0")) for s in d["jobs"][STATS]["steps"] if STATS_SCRIPT in (s.get("run") or "")]))


@pytest.mark.parametrize("line", [
    "gh pr merge --squash --admin", "git push --force origin HEAD:refs/heads/stats/x", "git push origin HEAD:main",
    "git push origin +HEAD:refs/heads/stats/x", "gh release delete v1 -y", "git tag -d v1",
    "twine upload dist/*", "git commit -m 'x' -m 'Co-Authored-By: someone'",
])
def test_check_stats_catches_a_step_that_does_more_than_open_a_pull_request(line):
    def f(d):
        d["jobs"][STATS]["steps"].append({"name": "more", "run": line})
    assert any("must only open a pull request" in p for p in check_stats(_mut(f))), line


@pytest.mark.parametrize("old, new, needle", [
    ('HEAD:refs/heads/$BRANCH', 'HEAD:refs/heads/main', "own stats/"),
    ('ls-remote', 'rev-parse', "already exists"),
    ('--base main', '--base release', "against main"),
    ('git diff --name-only', 'git diff --stat', "confine the change"),
    ('rest(old) != rest(new)', 'rest(old) == rest(old)', "confine the change"),
    ('263686995+azrollin@users.noreply.github.com', 'ci@example.com', "identity"),
])
def test_check_stats_catches_a_weakened_pull_request_step(old, new, needle):
    def f(d):
        for s in d["jobs"][STATS]["steps"]:
            if "gh pr create" in (s.get("run") or ""):
                s["run"] = s["run"].replace(old, new)
    assert any(needle in p for p in check_stats(_mut(f))), (old, new)


# the stats job's own run blocks, executed: a bare origin, a shimmed gh, a stubbed script

import os
import subprocess
import textwrap


def _stats_env(tmp_path, script_rc, gh_rc=0):
    """A clone of a bare origin whose stats/current.json the stub script edits (or not)."""
    origin, repo, bin_dir = tmp_path / "origin.git", tmp_path / "repo", tmp_path / "bin"
    git = lambda *a, cwd=None: subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout
    git("init", "-q", "--bare", "-b", "main", str(origin))
    git("clone", "-q", str(origin), str(repo))
    (repo / "stats").mkdir()
    (repo / "scripts").mkdir()
    (repo / "stats" / "current.json").write_text('{\n  "version": "1.2.3",\n  "last_updated": "old",\n'
                                                 '  "last_updated_by": "old",\n  "released": "2026-10-19"\n}\n')
    (repo / "scripts" / "stats_last_updated.py").write_text(textwrap.dedent(f"""
        import pathlib, sys
        if {script_rc} == 0:
            p = pathlib.Path("stats/current.json")
            p.write_text(p.read_text().replace('"last_updated": "old"', '"last_updated": "new"')
                                      .replace('"last_updated_by": "old"', '"last_updated_by": "release.yml"'))
        print("stub script", sys.argv[1:])
        sys.exit({script_rc})
        """))
    git("-c", "user.name=t", "-c", "user.email=t@t", "add", "-A", cwd=repo)
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base", cwd=repo)
    git("push", "-q", "origin", "HEAD:refs/heads/main", cwd=repo)
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(f'#!/usr/bin/env bash\necho "gh $@" >> "{tmp_path}/gh.log"\n[ {gh_rc} -eq 0 ] && echo https://example.test/pull/1\nexit {gh_rc}\n')
    gh.chmod(0o755)
    env = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "GITHUB_REF_NAME": "v1.2.3", "GITHUB_REPOSITORY": "o/r",
           "GITHUB_SERVER_URL": "https://github.test", "GITHUB_OUTPUT": str(tmp_path / "out"),
           "STATS_WAIT": "0", "STATS_PAUSE": "0", "GIT_CONFIG_GLOBAL": "/dev/null"}
    (tmp_path / "out").write_text("")
    return repo, origin, env


def _run_step(repo, env, needle):
    return subprocess.run(["bash", "-e", "-c", _stats_run(load(), needle)], cwd=repo, env=env,
                          capture_output=True, text=True, timeout=60)


def _outputs(tmp_path):
    return (tmp_path / "out").read_text().split()


def test_the_stamp_step_reports_a_change(tmp_path):
    repo, _, env = _stats_env(tmp_path, 0)
    r = _run_step(repo, env, STATS_SCRIPT)
    assert r.returncode == 0 and _outputs(tmp_path) == ["changed=true"], (r.stdout, r.stderr)
    assert "['1.2.3', '--wait', '0', '--pause', '0']" in r.stdout


def test_the_stamp_step_treats_exit_3_as_nothing_to_do(tmp_path):
    repo, _, env = _stats_env(tmp_path, 3)
    r = _run_step(repo, env, STATS_SCRIPT)
    assert r.returncode == 0 and _outputs(tmp_path) == ["changed=false"], (r.stdout, r.stderr)


@pytest.mark.parametrize("rc", [1, 2, 64])
def test_the_stamp_step_goes_red_on_a_refusal(tmp_path, rc):
    repo, _, env = _stats_env(tmp_path, rc)
    r = _run_step(repo, env, STATS_SCRIPT)
    assert r.returncode == 1 and _outputs(tmp_path) == [], (r.stdout, r.stderr)
    assert f"::error::the stats script exited {rc}" in r.stdout


def test_the_pr_step_pushes_one_new_branch_and_opens_the_pull_request(tmp_path):
    repo, origin, env = _stats_env(tmp_path, 0)
    assert _run_step(repo, env, STATS_SCRIPT).returncode == 0
    r = _run_step(repo, env, "gh pr create")
    assert r.returncode == 0, (r.stdout, r.stderr)
    g = lambda *a: subprocess.run(["git", "-C", str(origin), *a], capture_output=True, text=True, check=True).stdout
    assert g("for-each-ref", "--format=%(refname:short)", "refs/heads").split() == ["main", "stats/1.2.3-last-updated"]
    assert g("diff", "--name-only", "main", "stats/1.2.3-last-updated").split() == ["stats/current.json"]
    assert g("log", "-1", "--format=%an <%ae>|%B", "stats/1.2.3-last-updated").strip() == \
        "AZ <263686995+azrollin@users.noreply.github.com>|stats: 1.2.3 last_updated is the PyPI upload time"
    log = (tmp_path / "gh.log").read_text()
    assert "pr create --repo o/r --base main --head stats/1.2.3-last-updated --title stats: 1.2.3 last_updated is the PyPI upload time" in log
    assert not re.search(r"claude|anthropic|opus|sonnet|fable|astra|codex|gpt|co-authored|generated with|\bT(8|9|10|11)\b", log, re.I)


def test_a_refused_pull_request_still_leaves_the_branch_and_a_compare_link(tmp_path):
    repo, origin, env = _stats_env(tmp_path, 0, gh_rc=1)
    _run_step(repo, env, STATS_SCRIPT)
    r = _run_step(repo, env, "gh pr create")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert "::warning::stats/1.2.3-last-updated is pushed but the pull request was not opened" in r.stdout
    assert "https://github.test/o/r/compare/main...stats/1.2.3-last-updated?expand=1" in r.stdout
    assert "stats/1.2.3-last-updated" in subprocess.run(["git", "-C", str(origin), "branch", "--list"],
                                                        capture_output=True, text=True).stdout


def test_an_existing_branch_is_left_alone_without_force(tmp_path):
    repo, origin, env = _stats_env(tmp_path, 0)
    subprocess.run(["git", "-C", str(origin), "branch", "stats/1.2.3-last-updated", "main"], check=True)
    before = subprocess.run(["git", "-C", str(origin), "rev-parse", "stats/1.2.3-last-updated"],
                            capture_output=True, text=True).stdout
    _run_step(repo, env, STATS_SCRIPT)
    r = _run_step(repo, env, "gh pr create")
    assert r.returncode == 0 and "already exists on origin" in r.stdout, (r.stdout, r.stderr)
    after = subprocess.run(["git", "-C", str(origin), "rev-parse", "stats/1.2.3-last-updated"],
                           capture_output=True, text=True).stdout
    assert before == after and not (tmp_path / "gh.log").exists()


def test_a_change_of_the_wrong_shape_is_not_committed(tmp_path):
    repo, origin, env = _stats_env(tmp_path, 0)
    _run_step(repo, env, STATS_SCRIPT)
    (repo / "README.md").write_text("x\n")
    path = repo / "stats" / "current.json"
    path.write_text(path.read_text().replace('"released": "2026-10-19"', '"released": "2026-10-20"'))
    r = _run_step(repo, env, "gh pr create")
    assert r.returncode == 1 and "::error::REFUSED: unexpected change" in r.stdout, (r.stdout, r.stderr)
    assert subprocess.run(["git", "-C", str(origin), "for-each-ref", "--format=%(refname:short)", "refs/heads"], capture_output=True, text=True).stdout.split() == ["main"]


# the second release after the first automated stamp: last_updated_by is already release.yml,
# so the real script changes ONE line. Real script, real step blocks, no stub.

REAL_STATS = '{\n  "version": "1.2.3",\n  "last_updated": "%s",\n  "last_updated_by": "%s",\n  "released": "2026-10-19"\n}\n'
WRAPPER = """import importlib.util, sys
spec = importlib.util.spec_from_file_location("real", %r)
real = importlib.util.module_from_spec(spec)
spec.loader.exec_module(real)
fetch = lambda url: {"urls": [{"packagetype": "bdist_wheel", "upload_time_iso_8601": "2026-10-19T14:26:03.195413Z"}]}
sys.exit(real.main(sys.argv, fetch=fetch))
"""


def _real_script_env(tmp_path, last_updated, by, extra=""):
    repo, origin, env = _stats_env(tmp_path, 3)
    (repo / "scripts" / "stats_last_updated.py").write_text(WRAPPER % str(ROOT / "scripts" / "stats_last_updated.py"))
    (repo / "stats" / "current.json").write_text((REAL_STATS % (last_updated, by)).replace('  "released"', extra + '  "released"'))
    ident = ["-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", *ident, "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", *ident, "commit", "-q", "-m", "fixture"], cwd=repo, check=True)
    subprocess.run(["git", "push", "-q", "origin", "HEAD:refs/heads/main"], cwd=repo, check=True)
    return repo, origin, env


def _branch_diff(origin):
    return subprocess.run(["git", "-C", str(origin), "diff", "main", "stats/1.2.3-last-updated", "--", "stats/current.json"],
                          capture_output=True, text=True, check=True).stdout


def test_a_later_release_with_the_uploader_already_set_still_opens_its_pull_request(tmp_path):
    repo, origin, env = _real_script_env(tmp_path, "2026-10-12T09:00:00-07:00", "release.yml")
    stamp = _run_step(repo, env, STATS_SCRIPT)
    assert stamp.returncode == 0 and _outputs(tmp_path) == ["changed=true"], (stamp.stdout, stamp.stderr)
    pr = _run_step(repo, env, "gh pr create")
    assert pr.returncode == 0, (pr.stdout, pr.stderr)
    changed = [l for l in _branch_diff(origin).splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---"))]
    assert changed == ['-  "last_updated": "2026-10-12T09:00:00-07:00",',
                       '+  "last_updated": "2026-10-19T07:26:03-07:00",'], changed
    assert "pr create --repo o/r --base main" in (tmp_path / "gh.log").read_text()


def test_the_first_automated_stamp_still_changes_both_fields(tmp_path):
    repo, origin, env = _real_script_env(tmp_path, "2026-10-15T16:50:14-07:00", "sunglasses-publish-sh")
    assert _run_step(repo, env, STATS_SCRIPT).returncode == 0
    assert _run_step(repo, env, "gh pr create").returncode == 0
    changed = [l for l in _branch_diff(origin).splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---"))]
    assert len(changed) == 4 and '+  "last_updated_by": "release.yml",' in changed, changed


def test_a_change_to_a_second_file_is_not_committed(tmp_path):
    repo, origin, env = _stats_env(tmp_path, 0)
    _run_step(repo, env, STATS_SCRIPT)
    (repo / "scripts" / "stats_last_updated.py").write_text("print('edited')\n")
    r = _run_step(repo, env, "gh pr create")
    assert r.returncode == 1 and "::error::REFUSED: unexpected change" in r.stdout, (r.stdout, r.stderr)


def test_an_unchanged_tree_is_not_committed(tmp_path):
    repo, origin, env = _stats_env(tmp_path, 3)
    r = _run_step(repo, env, "gh pr create")
    assert r.returncode == 1 and "::error::REFUSED: unexpected change" in r.stdout, (r.stdout, r.stderr)


# the boundary cases the guard has to hold, each through the real step blocks

def _no_pr_and_no_branch(tmp_path, origin):
    refs = subprocess.run(["git", "-C", str(origin), "for-each-ref", "--format=%(refname:short)", "refs/heads"],
                          capture_output=True, text=True).stdout.split()
    return refs == ["main"] and not (tmp_path / "gh.log").exists()


def test_a_nested_timestamp_is_refused_by_the_real_script_and_nothing_is_pushed(tmp_path):
    repo, origin, env = _real_script_env(tmp_path, "x", "y")
    nested = ('{\n  "version": "1.2.3",\n  "meta": {\n    "last_updated": "2026-10-12T09:00:00-07:00",\n'
              '    "last_updated_by": "release.yml"\n  },\n  "released": "2026-10-19"\n}\n')
    (repo / "stats" / "current.json").write_text(nested)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-am", "nested"], cwd=repo, check=True)
    subprocess.run(["git", "push", "-q", "origin", "HEAD:refs/heads/main"], cwd=repo, check=True)
    stamp = _run_step(repo, env, STATS_SCRIPT)
    assert stamp.returncode == 1 and _outputs(tmp_path) == [], (stamp.stdout, stamp.stderr)
    assert "top-level strings" in stamp.stdout
    assert (repo / "stats" / "current.json").read_text() == nested
    assert _no_pr_and_no_branch(tmp_path, origin)


def _edited_pr_step(tmp_path, edit, extra=""):
    """Stamp with the real script, then let `edit` change the file, then run the PR step."""
    repo, origin, env = _real_script_env(tmp_path, "2026-10-12T09:00:00-07:00", "release.yml", extra)
    assert _run_step(repo, env, STATS_SCRIPT).returncode == 0
    path = repo / "stats" / "current.json"
    path.write_text(edit(path.read_text()))
    r = _run_step(repo, env, "gh pr create")
    return r, tmp_path, origin


@pytest.mark.parametrize("edit", [
    # another property on a line the old guard allowed by prefix
    lambda text: text.replace('"last_updated_by": "release.yml",', '"last_updated_by": "release.yml", "released": "2026-10-20",'),
    # a different value on the released line
    lambda text: text.replace('"released": "2026-10-19"', '"released": "2026-10-20"'),
    # a nested copy of the field name added on its own line
    lambda text: text.replace('"released"', '"x": {"last_updated": "1"},\n  "released"'),
    # a reformatting of the whole file that leaves the parsed document alone
    lambda text: text.replace("\n  ", "\n      "),
    # the stamped values removed
    lambda text: text.replace('"last_updated_by": "release.yml",', '"last_updated_by": 7,'),
])
def test_the_pr_step_refuses_an_edit_outside_the_two_top_level_values(tmp_path, edit):
    r, tp, origin = _edited_pr_step(tmp_path, edit)
    assert r.returncode == 1 and "::error::REFUSED: unexpected change" in r.stdout, (r.stdout, r.stderr)
    assert _no_pr_and_no_branch(tp, origin)


@pytest.mark.parametrize("extra, edit", [
    # an unrelated true turned into the number 1: equal in Python, different in JSON
    ('  "beta": true,\n', lambda text: text.replace('"beta": true', '"beta": 1')),
    ('  "ratio": 1,\n', lambda text: text.replace('"ratio": 1', '"ratio": 1.0')),
    # one unrelated line re-indented (inside the old two-line budget)
    ('  "beta": true,\n', lambda text: text.replace('  "beta": true', '      "beta": true')),
    # the two stamped keys swapped places
    ('', lambda text: text.replace('  "last_updated": "2026-10-19T07:26:03-07:00",\n  "last_updated_by": "release.yml",\n',
                                   '  "last_updated_by": "release.yml",\n  "last_updated": "2026-10-19T07:26:03-07:00",\n')),
    # the whole file converted from LF to CRLF: same parsed document, every line differs
    ('', lambda text: text.replace("\n", "\r\n")),
])
def test_the_pr_step_keeps_json_types_and_every_other_line(tmp_path, extra, edit):
    repo, origin, env = _real_script_env(tmp_path, "2026-10-12T09:00:00-07:00", "release.yml", extra)
    assert _run_step(repo, env, STATS_SCRIPT).returncode == 0
    path = repo / "stats" / "current.json"
    before = path.read_bytes().decode()
    # bytes, not read_text/write_text: those translate CRLF and would hide the very edit under test
    path.write_bytes(edit(before).encode())
    assert path.read_bytes() != before.encode()
    r = _run_step(repo, env, "gh pr create")
    assert r.returncode == 1 and "::error::REFUSED: unexpected change" in r.stdout, (r.stdout, r.stderr)
    assert _no_pr_and_no_branch(tmp_path, origin)


def _committed_with_endings(tmp_path, ending):
    """A stats file committed with CRLF (or one CRLF line among LF ones), before any stamp."""
    repo, origin, env = _stats_env(tmp_path, 3)
    path = repo / "stats" / "current.json"
    lf = path.read_bytes()
    committed = lf.replace(b"\n", b"\r\n") if ending == "crlf" else lf.replace(b'"version": "1.2.3",\n', b'"version": "1.2.3",\r\n')
    assert committed != lf
    path.write_bytes(committed)
    ident = ["-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", *ident, "commit", "-q", "-am", "endings"], cwd=repo, check=True)
    subprocess.run(["git", "push", "-q", "origin", "HEAD:refs/heads/main"], cwd=repo, check=True)
    return repo, origin, env, committed


def _stamped(data):
    return data.replace(b'"last_updated": "old"', b'"last_updated": "new"').replace(
        b'"last_updated_by": "old"', b'"last_updated_by": "release.yml"')


@pytest.mark.parametrize("ending", ["crlf", "mixed"])
def test_the_pr_step_accepts_a_stamp_that_keeps_the_endings_it_found(tmp_path, ending):
    repo, origin, env, committed = _committed_with_endings(tmp_path, ending)
    (repo / "stats" / "current.json").write_bytes(_stamped(committed))
    r = _run_step(repo, env, "gh pr create")
    assert r.returncode == 0 and "REFUSED" not in r.stdout, (r.stdout, r.stderr)
    assert "pr create --repo o/r --base main" in (tmp_path / "gh.log").read_text()


def test_the_pr_step_refuses_a_stamp_that_turns_committed_crlf_into_lf(tmp_path):
    repo, origin, env, committed = _committed_with_endings(tmp_path, "crlf")
    (repo / "stats" / "current.json").write_bytes(_stamped(committed).replace(b"\r\n", b"\n"))
    r = _run_step(repo, env, "gh pr create")
    assert r.returncode == 1 and "::error::REFUSED: unexpected change" in r.stdout, (r.stdout, r.stderr)
    assert _no_pr_and_no_branch(tmp_path, origin)


@pytest.mark.parametrize("ending", ["crlf", "mixed"])
def test_the_real_stamp_then_the_pr_step_keep_committed_endings(tmp_path, ending):
    repo, origin, env = _real_script_env(tmp_path, "2026-10-12T09:00:00-07:00", "release.yml")
    path = repo / "stats" / "current.json"
    lf = path.read_bytes()
    committed = lf.replace(b"\n", b"\r\n") if ending == "crlf" else lf.replace(b'"version": "1.2.3",\n', b'"version": "1.2.3",\r\n')
    assert committed != lf
    path.write_bytes(committed)
    ident = ["-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", *ident, "commit", "-q", "-am", "endings"], cwd=repo, check=True)
    subprocess.run(["git", "push", "-q", "origin", "HEAD:refs/heads/main"], cwd=repo, check=True)
    stamp = _run_step(repo, env, STATS_SCRIPT)
    assert stamp.returncode == 0 and _outputs(tmp_path) == ["changed=true"], (stamp.stdout, stamp.stderr)
    stamped = path.read_bytes()
    assert stamped != committed and stamped.count(b"\r\n") == committed.count(b"\r\n")
    r = _run_step(repo, env, "gh pr create")
    assert r.returncode == 0 and "REFUSED" not in r.stdout, (r.stdout, r.stderr)
    assert "pr create --repo o/r --base main" in (tmp_path / "gh.log").read_text()


def test_the_pr_step_refuses_a_file_that_is_not_a_json_object(tmp_path):
    r, tp, origin = _edited_pr_step(tmp_path, lambda text: "[]\n")
    assert r.returncode == 1 and "::error::REFUSED: unexpected change" in r.stdout, (r.stdout, r.stderr)
    assert _no_pr_and_no_branch(tp, origin)


# ── the registry job: the MCP registry entry, published with this workflow's own OIDC identity ──
# The registry gives our organization namespace only to a caller that proves its organization role. The job asks for
# an OIDC token and a read of the code and nothing else, runs after the upload to PyPI, uses a publisher tool pinned
# by version and sha256, and no other job waits for it.

REGISTRY = "registry"
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
VERSION_PIN = re.compile(r"^v\d+\.\d+\.\d+$")


def _registry_runs(doc):
    job = (doc.get("jobs") or {}).get(REGISTRY) or {}
    return [(s or {}).get("run", "") or "" for s in job.get("steps") or []]


def check_registry(doc):
    problems = []
    jobs = (doc or {}).get("jobs") or {}
    job = jobs.get(REGISTRY)
    if not isinstance(job, dict):
        return [f"{REGISTRY} job is absent"]

    needs = job.get("needs") or []
    needs = [needs] if isinstance(needs, str) else list(needs)
    if PUBLISH not in needs:
        problems.append(f"{REGISTRY} must need {PUBLISH}: the registry checks that the version is on PyPI")
    cond = str(job.get("if") or "")
    if re.search(r"always\(\)|failure\(\)|cancelled\(\)", cond):
        problems.append(f"{REGISTRY} runs after a failed publish: its `if` is `{cond}`")
    if job.get("continue-on-error") is not True:
        problems.append(f"{REGISTRY} must set continue-on-error: true on the job, or a registry problem turns a good release run red")
    if any((s or {}).get("continue-on-error") is True for s in job.get("steps") or []):
        problems.append(f"{REGISTRY} has a step with continue-on-error: the job must fail visibly, not hide the failure inside a green job")

    for other, spec in jobs.items():
        n = (spec or {}).get("needs") or []
        n = [n] if isinstance(n, str) else list(n)
        if REGISTRY in n:
            problems.append(f"{other} depends on {REGISTRY}: the upload and the evidence must not wait for the registry")

    perms = job.get("permissions") or {}
    if perms != {"id-token": "write", "contents": "read"}:
        problems.append(f"{REGISTRY} must ask for id-token: write and contents: read and nothing else, found {perms}")
    for other, spec in jobs.items():
        if other not in (REGISTRY, "provenance", PUBLISH) and "id-token" in ((spec or {}).get("permissions") or {}):
            problems.append(f"{other} has id-token: write, which only provenance, {PUBLISH} and {REGISTRY} need")

    env = job.get("env") or {}
    if not VERSION_PIN.match(str(env.get("MCP_PUBLISHER_VERSION", ""))):
        problems.append(f"{REGISTRY} must pin the publisher tool to a release tag (MCP_PUBLISHER_VERSION), found {env.get('MCP_PUBLISHER_VERSION')!r}")
    if not SHA256_HEX.match(str(env.get("MCP_PUBLISHER_SHA256", ""))):
        problems.append(f"{REGISTRY} must pin the publisher archive by sha256 (MCP_PUBLISHER_SHA256)")

    runs = _registry_runs(doc)
    whole = "\n".join(runs)
    if "releases/latest" in whole:
        problems.append(f"{REGISTRY} downloads a moving release (releases/latest)")
    pin_at = next((i for i, r in enumerate(runs) if "sha256sum -c" in r and "MCP_PUBLISHER_SHA256" in r), None)
    run_at = next((i for i, r in enumerate(runs) if "./mcp-publisher " in r.replace("./mcp-publisher --version", "")), None)
    if pin_at is None:
        problems.append(f"{REGISTRY} never checks the downloaded archive against MCP_PUBLISHER_SHA256")
    elif run_at is not None and run_at <= pin_at and "tar xzf" not in runs[run_at]:
        problems.append(f"{REGISTRY} runs the tool before the archive is checked")
    if pin_at is not None and "tar xzf" in runs[pin_at] and runs[pin_at].index("tar xzf") < runs[pin_at].index("sha256sum -c"):
        problems.append(f"{REGISTRY} unpacks the archive before it is checked")
    if pin_at is not None:
        pin_lines = [ln.strip() for ln in runs[pin_at].split("\n") if ln.strip() and not ln.strip().startswith("#")]
        if not pin_lines or pin_lines[0] != "set -euo pipefail" or re.search(r"\|\|\s*(true|:)|;\s*true|set \+e", runs[pin_at]):
            problems.append(f"{REGISTRY} checksum step can pass when the check fails: it must start with set -euo pipefail and never swallow the result")
    login = [i for i, r in enumerate(runs) if re.search(r"\./mcp-publisher\s+login\b", r)]
    if not login or not all(re.search(r"\./mcp-publisher\s+login\s+github-oidc\b", runs[i]) for i in login):
        problems.append(f"{REGISTRY} must log in with `login github-oidc` and no other way")
    if re.search(r"--token|MCP_GITHUB_TOKEN|GITHUB_TOKEN", whole) or "secrets." in str(job):
        problems.append(f"{REGISTRY} must not use a stored token or any secret")
    publish = [i for i, r in enumerate(runs) if re.search(r"\./mcp-publisher\s+publish\b", r)]
    if not publish or (login and min(publish) < max(login)):
        problems.append(f"{REGISTRY} must publish after it has logged in")
    steps = job.get("steps") or []
    guard_at = next((i for i, r in enumerate(runs) if "GITHUB_REF_NAME" in r and "server.json" in r), None)
    if guard_at is None:
        problems.append(f"{REGISTRY} does not check that server.json describes the tag")
    else:
        guard = runs[guard_at]
        for part, pattern in (("the registry name", r"doc\.get\(\"name\"\)\s*!="), ("the document version", r"doc\.get\(\"version\"\)\s*!=\s*tag"),
                              ("each package version", r"package\.get\(\"version\"\)\s*!=\s*tag")):
            if not re.search(pattern, guard):
                problems.append(f"{REGISTRY} does not compare {part} in the server.json check")
        if "sys.exit(" not in guard:
            problems.append(f"{REGISTRY} does not stop when the server.json check finds a problem")
        if login and guard_at > min(login):
            problems.append(f"{REGISTRY} logs in before it has checked server.json against the tag")
    for s in steps:
        uses = (s or {}).get("uses")
        if uses and not PINNED.match(uses):
            problems.append(f"{REGISTRY} uses an unpinned action: {uses}")

    # the event that starts the run: a push of a version tag and nothing else
    trigger = doc.get("on", doc.get(True)) or {}
    if not isinstance(trigger, dict) or set(trigger) != {"push"} or set(trigger["push"] or {}) != {"tags"}:
        problems.append(f"the workflow must start only on a push of a version tag, so {REGISTRY} never runs on a branch or a pull request, found {trigger}")
    elif (trigger["push"] or {}).get("tags") != ["v[0-9]+.[0-9]+.[0-9]+"]:
        problems.append(f"the tag filter must admit only three-part version tags, found {(trigger['push'] or {}).get('tags')}")

    # no step may override the success condition of the one before it, except the closing report
    closing = steps[-1] if steps else {}
    for s in steps[:-1]:
        if re.search(r"always\(\)|failure\(\)|cancelled\(\)|success\(\)", str((s or {}).get("if") or "")):
            problems.append(f"{REGISTRY} has a step with its own failure condition: {(s or {}).get('name')!r}")
    if "failure()" not in str(closing.get("if") or "") or "::error::" not in (closing.get("run") or ""):
        problems.append(f"{REGISTRY} must end with a step that runs when any earlier step failed and writes an ::error:: annotation")

    # nothing prints a credential, and no run line carries an Actions expression (it is pasted into the script)
    if re.search(r"ACTIONS_ID_TOKEN|ACTIONS_RUNTIME|TOKEN|printenv|set -x|xtrace|^\s*env\s*$|--debug", whole, re.M):
        problems.append(f"{REGISTRY} may print a runtime credential")
    if "${{" in whole:
        problems.append(f"{REGISTRY} has an Actions expression in a run line: it is pasted into the script")
    return problems


def test_the_workflow_has_a_sound_registry_job():
    assert check_registry(load()) == []


def test_the_registry_job_comes_after_the_upload_and_nothing_waits_for_it():
    jobs = load()["jobs"]
    assert jobs[REGISTRY]["needs"] == PUBLISH
    assert not [j for j, spec in jobs.items() if REGISTRY in ([spec.get("needs")] if isinstance(spec.get("needs"), str) else spec.get("needs") or [])]


def test_the_registry_job_holds_an_identity_token_and_a_read_and_nothing_else():
    assert load()["jobs"][REGISTRY]["permissions"] == {"id-token": "write", "contents": "read"}


def test_the_registry_job_cannot_turn_the_release_run_red():
    assert load()["jobs"][REGISTRY]["continue-on-error"] is True


def _registry_step(doc, needle):
    return next(s for s in doc["jobs"][REGISTRY]["steps"] if needle in (s.get("run") or ""))


def _swap_lines(step, first, second):
    lines = step["run"].split("\n")
    a = next(i for i, ln in enumerate(lines) if first in ln)
    b = next(i for i, ln in enumerate(lines) if second in ln)
    lines[a], lines[b] = lines[b], lines[a]
    step["run"] = "\n".join(lines)


def _swap_steps(doc, first, second):
    steps = doc["jobs"][REGISTRY]["steps"]
    a = next(i for i, st in enumerate(steps) if first in (st.get("run") or ""))
    b = next(i for i, st in enumerate(steps) if second in (st.get("run") or ""))
    steps[a], steps[b] = steps[b], steps[a]


def _problems(fn):
    return check_registry(_mut(fn))


def _registry_guard(doc):
    return _registry_step(doc, "GITHUB_REF_NAME")


def _drop(doc, needle):
    step = _registry_guard(doc)
    lines = step["run"].split("\n")
    assert sum(needle in line for line in lines) == 1, needle
    step["run"] = "\n".join(line for line in lines if needle not in line)


def test_the_closing_step_tells_the_run_page_about_a_failure_of_any_earlier_step():
    steps = load()["jobs"][REGISTRY]["steps"]
    assert "failure()" in steps[-1]["if"] and "::error::" in steps[-1]["run"]
    assert not any("if" in s for s in steps[:-1])


@pytest.mark.parametrize("name,fn,needle", [
    ("an absent job", lambda d: d["jobs"].pop(REGISTRY), "job is absent"),
    ("the PyPI prerequisite is changed to another job", lambda d: d["jobs"][REGISTRY].update(needs="build"), "the registry checks that the version is on PyPI"),
    ("the PyPI prerequisite is dropped", lambda d: d["jobs"][REGISTRY].pop("needs"), "the registry checks that the version is on PyPI"),
    ("a wider permission", lambda d: d["jobs"][REGISTRY]["permissions"].update({"contents": "write"}), "must ask for id-token: write and contents: read and nothing else"),
    ("an extra permission", lambda d: d["jobs"][REGISTRY]["permissions"].update({"pull-requests": "write"}), "must ask for id-token: write and contents: read and nothing else"),
    ("no identity token", lambda d: d["jobs"][REGISTRY]["permissions"].pop("id-token"), "must ask for id-token: write and contents: read and nothing else"),
    ("the job can fail quietly", lambda d: d["jobs"][REGISTRY].pop("continue-on-error"), "must set continue-on-error: true on the job"),
    ("a step can fail quietly", lambda d: d["jobs"][REGISTRY]["steps"][2].update({"continue-on-error": True}), "has a step with continue-on-error"),
    ("another job waits for it", lambda d: d["jobs"]["release-assets"].update(needs=["build", "sbom", REGISTRY]), "the upload and the evidence must not wait for the registry"),
    ("an unpinned tool version", lambda d: d["jobs"][REGISTRY]["env"].update(MCP_PUBLISHER_VERSION="latest"), "must pin the publisher tool to a release tag"),
    ("no sha256 pin", lambda d: d["jobs"][REGISTRY]["env"].pop("MCP_PUBLISHER_SHA256"), "must pin the publisher archive by sha256"),
    ("a short sha256 pin", lambda d: d["jobs"][REGISTRY]["env"].update(MCP_PUBLISHER_SHA256="a06c9096"), "must pin the publisher archive by sha256"),
    ("a moving release", lambda d: _registry_step(d, "releases/download").update(run=_registry_step(d, "releases/download")["run"].replace("download/${MCP_PUBLISHER_VERSION}", "latest/download")), "downloads a moving release"),
    ("an archive that is never checked", lambda d: _registry_step(d, "sha256sum -c").update(run="tar xzf x"), "never checks the downloaded archive"),
    ("the checksum result is swallowed", lambda d: _registry_step(d, "sha256sum -c").update(run=_registry_step(d, "sha256sum -c")["run"].replace("sha256sum -c -", "sha256sum -c - || true")), "can pass when the check fails"),
    ("the checksum step does not stop on an error", lambda d: _registry_step(d, "sha256sum -c").update(run=_registry_step(d, "sha256sum -c")["run"].replace("set -euo pipefail\n", "")), "can pass when the check fails"),
    ("the checksum step turns the stop off", lambda d: _registry_step(d, "sha256sum -c").update(run=_registry_step(d, "sha256sum -c")["run"].replace("set -euo pipefail\n", "set -euo pipefail\nset +e\n")), "can pass when the check fails"),
    ("the unpack comes before the check", lambda d: _swap_lines(_registry_step(d, "sha256sum -c"), 'tar xzf "$archive" mcp-publisher', 'echo "${MCP_PUBLISHER_SHA256}  ${archive}" | sha256sum -c -'), "unpacks the archive before it is checked"),
    ("the tool is run before the check", lambda d: d["jobs"][REGISTRY]["steps"].insert(2, {"name": "x", "run": "./mcp-publisher --help"}), "runs the tool before the archive is checked"),
    ("the login method is lost", lambda d: _registry_step(d, "login github-oidc").update(run="./mcp-publisher login"), "must log in with `login github-oidc`"),
    ("the login is not there", lambda d: _registry_step(d, "login github-oidc").update(run="echo skipped"), "must log in with `login github-oidc`"),
    ("the device login", lambda d: _registry_step(d, "login github-oidc").update(run="./mcp-publisher login github"), "must log in with `login github-oidc`"),
    ("the publish comes before the login", lambda d: _swap_steps(d, "login github-oidc", "mcp-publisher publish"), "must publish after it has logged in"),
    ("a stored token", lambda d: _registry_step(d, "login github-oidc").update(run="./mcp-publisher login github --token ${{ secrets.T }}"), "stored token or any secret"),
    ("an unpinned action", lambda d: d["jobs"][REGISTRY]["steps"][0].update(uses="actions/checkout@v5"), "uses an unpinned action"),
    ("the whole server.json check is gone", lambda d: d["jobs"][REGISTRY]["steps"].pop(1), "does not check that server.json describes the tag"),
    ("the id-token on another job", lambda d: d["jobs"]["sbom"]["permissions"].update({"id-token": "write"}), "has id-token: write, which only"),
    ("the tag pattern is widened to every tag starting with v", lambda d: d.__setitem__("on", {"push": {"tags": ["v*"]}}), "the tag filter must admit only three-part version tags"),
    ("the tag pattern is widened to every tag", lambda d: d.__setitem__("on", {"push": {"tags": ["*"]}}), "the tag filter must admit only three-part version tags"),
    ("a second tag pattern is added", lambda d: d.__setitem__("on", {"push": {"tags": ["v[0-9]+.[0-9]+.[0-9]+", "release-*"]}}), "the tag filter must admit only three-part version tags"),
    ("the annotation step is removed", lambda d: d["jobs"][REGISTRY]["steps"].pop(), "must end with a step"),
    ("the annotation step runs on success only", lambda d: d["jobs"][REGISTRY]["steps"][-1].update({"if": "success()"}), "must end with a step"),
    ("the annotation step has no if", lambda d: d["jobs"][REGISTRY]["steps"][-1].pop("if"), "must end with a step"),
    ("the annotation step writes no annotation", lambda d: d["jobs"][REGISTRY]["steps"][-1].update(run="echo done"), "must end with a step"),
    ("a step is added after the annotation step", lambda d: d["jobs"][REGISTRY]["steps"].append({"name": "x", "run": "echo x"}), "must end with a step"),
    ("the checksum step runs after a failure", lambda d: _registry_step(d, "sha256sum -c").update({"if": "always()"}), "own failure condition"),
    ("the login step runs after a failure", lambda d: _registry_step(d, "login github-oidc").update({"if": "${{ !cancelled() }}"}), "own failure condition"),
    ("the whole job runs after a failed upload", lambda d: d["jobs"][REGISTRY].update({"if": "always()"}), "runs after a failed publish"),
    ("the whole job runs after a cancelled upload", lambda d: d["jobs"][REGISTRY].update({"if": "${{ !cancelled() }}"}), "runs after a failed publish"),
    ("the run starts on a pull request", lambda d: d.__setitem__("on", {"push": {"tags": ["v*"]}, "pull_request": {}}), "must start only on a push of a version tag"),
    ("the run starts on a push to a branch", lambda d: d.__setitem__("on", {"push": {"tags": ["v*"], "branches": ["main"]}}), "must start only on a push of a version tag"),
    ("the run starts on a manual dispatch", lambda d: d.__setitem__("on", {"push": {"tags": ["v*"]}, "workflow_dispatch": {}}), "must start only on a push of a version tag"),
    ("the registry name is not compared", lambda d: _drop(d, 'doc.get("name") !='), "does not compare the registry name"),
    ("the document version is not compared", lambda d: _drop(d, 'doc.get("version") != tag'), "does not compare the document version"),
    ("the package versions are not compared", lambda d: _drop(d, 'package.get("version") != tag'), "does not compare each package version"),
    ("a mismatch does not stop the job", lambda d: _registry_guard(d).update(run=_registry_guard(d)["run"].replace("sys.exit(", "print(")), "does not stop when"),
    ("the check runs after the login", lambda d: d["jobs"][REGISTRY]["steps"].insert(len(d["jobs"][REGISTRY]["steps"]) - 3, d["jobs"][REGISTRY]["steps"].pop(1)), "logs in before"),
    ("a stored token is added and the login method is kept", lambda d: _registry_step(d, "login github-oidc").update(env={"MCP_TOKEN": "${{ secrets.REGISTRY_TOKEN }}"}), "stored token or any secret"),
    ("a runtime credential is printed", lambda d: _registry_step(d, "login github-oidc").update(run='echo "$ACTIONS_ID_TOKEN_REQUEST_TOKEN"\n./mcp-publisher login github-oidc'), "may print a runtime credential"),
    ("every variable is printed", lambda d: _registry_step(d, "login github-oidc").update(run="printenv\n./mcp-publisher login github-oidc"), "may print a runtime credential"),
    ("the shell is traced", lambda d: _registry_step(d, "login github-oidc").update(run="set -x\n./mcp-publisher login github-oidc"), "may print a runtime credential"),
    ("an Actions expression is pasted into a run line", lambda d: _registry_step(d, "login github-oidc").update(run="./mcp-publisher login github-oidc # ${{ github.event.head_commit.message }}"), "Actions expression in a run line"),
], ids=lambda v: v if isinstance(v, str) and " " in v and not v.startswith(("must", "does", "own", "runs", "logs", "stored", "may", "Actions")) else None)
def test_each_guard_of_the_registry_job_has_a_control_that_names_it(name, fn, needle):
    problems = _problems(fn)
    assert any(needle in p for p in problems), (name, problems)


def test_the_unmutated_document_is_the_control_for_the_registry_rules():
    assert check_registry(copy.deepcopy(load())) == [] and check_release(copy.deepcopy(load())) == []



# ── the image job: the container image of the command-line tool, pushed to GitHub's registry ──
# Built from nothing but the wheel this run built: the hash of dist/ goes into a requirements file and pip runs in
# hash-checking mode. The job asks for a read of the code and a write of packages and nothing else, uses no secret except
# the run's own token, runs after the upload to PyPI, checks the image before it logs in, and no other job waits for it.

IMAGE_JOB = "image"
DOCKERFILE = ROOT / "container" / "Dockerfile"


def _image_runs(doc):
    job = (doc.get("jobs") or {}).get(IMAGE_JOB) or {}
    return [(s or {}).get("run", "") or "" for s in job.get("steps") or []]


def check_image(doc):
    problems = []
    jobs = (doc or {}).get("jobs") or {}
    job = jobs.get(IMAGE_JOB)
    if not isinstance(job, dict):
        return [f"{IMAGE_JOB} job is absent"]

    needs = job.get("needs") or []
    needs = [needs] if isinstance(needs, str) else list(needs)
    if PUBLISH not in needs:
        problems.append(f"{IMAGE_JOB} must need {PUBLISH}: the image installs the version from PyPI")
    cond = str(job.get("if") or "")
    if re.search(r"always\(\)|failure\(\)|cancelled\(\)", cond):
        problems.append(f"{IMAGE_JOB} runs after a failed publish: its `if` is `{cond}`")
    if job.get("continue-on-error") is not True:
        problems.append(f"{IMAGE_JOB} must set continue-on-error: true on the job, or an image problem turns a good release run red")
    if any((s or {}).get("continue-on-error") is True for s in job.get("steps") or []):
        problems.append(f"{IMAGE_JOB} has a step with continue-on-error: the job must fail visibly, not hide the failure inside a green job")
    for other, spec in jobs.items():
        n = (spec or {}).get("needs") or []
        n = [n] if isinstance(n, str) else list(n)
        if IMAGE_JOB in n:
            problems.append(f"{other} depends on {IMAGE_JOB}: the upload and the evidence must not wait for the image")

    if job.get("concurrency") != {"group": "ghcr-image", "cancel-in-progress": False}:
        problems.append(f"{IMAGE_JOB} must run one at a time across release runs (concurrency group ghcr-image, cancel-in-progress false), found {job.get('concurrency')!r}")
    perms = job.get("permissions") or {}
    if perms != {"contents": "read", "packages": "write"}:
        problems.append(f"{IMAGE_JOB} must ask for contents: read and packages: write and nothing else, found {perms}")
    for other, spec in jobs.items():
        if other != IMAGE_JOB and "packages" in ((spec or {}).get("permissions") or {}):
            problems.append(f"{other} has a packages permission, which only {IMAGE_JOB} needs")
    if (job.get("env") or {}).get("IMAGE") != "ghcr.io/sunglasses-dev/sunglasses":
        problems.append(f"{IMAGE_JOB} must name the image ghcr.io/sunglasses-dev/sunglasses in env IMAGE, found {(job.get('env') or {}).get('IMAGE')!r}")

    steps = job.get("steps") or []
    runs = _image_runs(doc)
    whole = "\n".join(runs)
    for s in steps:
        uses = (s or {}).get("uses")
        if uses and not PINNED.match(uses):
            problems.append(f"{IMAGE_JOB} uses an unpinned action: {uses}")

    # no secret but the run's own token, and no expression in a run line
    secrets = re.findall(r"secrets\.([A-Za-z0-9_]+)", str(job))
    if any(name != "GITHUB_TOKEN" for name in secrets):
        problems.append(f"{IMAGE_JOB} must not use a stored secret: it holds {sorted(set(secrets))}")
    if "${{" in whole:
        problems.append(f"{IMAGE_JOB} has an Actions expression in a run line: it is pasted into the script")
    if re.search(r"printenv|set -x|xtrace|^\s*env\s*$|--debug", whole, re.M):
        problems.append(f"{IMAGE_JOB} may print a credential")

    def first(pattern, exclude=None):
        return next((i for i, r in enumerate(runs) if re.search(pattern, r)), None)

    wrote = first(r"--hash=sha256:")
    built = first(r"docker build\b")
    checked = first(r"docker run\b.*--version|--version\b")
    login = first(r"docker login\b")
    pushed = first(r"docker push\b")
    # the hash comes from the wheel this run built, never from PyPI
    if wrote is None or not re.search(r'sha256sum\s+"?\$wheel', runs[wrote]) or 'dist/' not in runs[wrote]:
        problems.append(f"{IMAGE_JOB} must write the hash of the wheel in dist/ into the requirements file")
    if wrote is not None and "pypi.org" in runs[wrote]:
        problems.append(f"{IMAGE_JOB} reads a hash or a file from PyPI: the pin must come from the wheel this run built")
    # PyPI's own statement of the wheel's hash is read once, after the upload, and only to be compared with the local one
    compared = first(r"pypi\.org/pypi/sunglasses/\$\{VERSION\}/json")
    if compared is None:
        problems.append(f"{IMAGE_JOB} never compares PyPI's hash of the wheel with the wheel this run built")
    else:
        body = runs[compared]
        if not re.search(r'\[\s*"\$remote_hash"\s*=\s*"\$local_hash"\s*\]\s*\|\|[^\n]*exit 1', body):
            problems.append(f"{IMAGE_JOB} does not stop when PyPI's hash of the wheel differs from the local one")
        if not re.search(r'sha256sum\s+"dist/', body):
            problems.append(f"{IMAGE_JOB} compares PyPI's hash with something other than the wheel in dist/")
        if not re.search(r'-ge 5\b', body):
            problems.append(f"{IMAGE_JOB} does not give up on a PyPI answer that never comes")
        if built is not None and built < compared:
            problems.append(f"{IMAGE_JOB} builds the image before it has compared PyPI's hash with the wheel")
        if login is not None and login < compared:
            problems.append(f"{IMAGE_JOB} logs in before it has compared PyPI's hash with the wheel")
    if built is None:
        problems.append(f"{IMAGE_JOB} never builds the image")
    else:
        if "--no-cache" not in runs[built]:
            problems.append(f"{IMAGE_JOB} builds with a layer cache: it must build fresh")
        if not re.search(r'-ge 5\b', runs[built]) or 'exit 1' not in runs[built]:
            problems.append(f"{IMAGE_JOB} does not give up on a build that keeps failing")
        labels = re.findall(r'--label\s+"([^"]+)"', runs[built])
        want = ["org.opencontainers.image.source=https://github.com/${GITHUB_REPOSITORY}",
                "org.opencontainers.image.version=${VERSION}", "org.opencontainers.image.licenses=MIT"]
        if labels != want:
            problems.append(f"{IMAGE_JOB} must label the image with its source, version and licenses (MIT), found {labels}")
    if wrote is not None and built is not None and built < wrote:
        problems.append(f"{IMAGE_JOB} builds before it writes the hash-checked requirement")
    if not checked:
        problems.append(f"{IMAGE_JOB} never checks the image's version before pushing it")
    else:
        body = runs[checked]
        if not re.search(r"--entrypoint id\b[^\n]*\s-u\b", body):
            problems.append(f"{IMAGE_JOB} does not check that the image runs as an unprivileged user")
        if "scan_text" not in body or "tools/list" not in body:
            problems.append(f"{IMAGE_JOB} does not check the MCP handshake through the image")
        elif "json.loads" not in body or 't.get("name") == "scan_text"' not in body or "grep" in body:
            problems.append(f"{IMAGE_JOB} must read the MCP replies as JSON-RPC and look for a tool named exactly scan_text, not search the output for a word")
        if re.search(r'\[\s*"\$\(docker run', body):
            problems.append(f"{IMAGE_JOB} compares a docker run inside a test, which hides a failed run when its output looks right")
    if login is None:
        problems.append(f"{IMAGE_JOB} never logs in to the registry")
    else:
        if not re.search(r"docker login ghcr\.io\b", runs[login]) or "--password-stdin" not in runs[login]:
            problems.append(f"{IMAGE_JOB} must log in to ghcr.io with --password-stdin")
        if checked is not None and login < checked:
            problems.append(f"{IMAGE_JOB} logs in before it has checked the image")
    if pushed is None:
        problems.append(f"{IMAGE_JOB} never pushes the image")
    else:
        if login is not None and pushed < login:
            problems.append(f"{IMAGE_JOB} pushes before it has logged in")
        if checked is not None and pushed < checked:
            problems.append(f"{IMAGE_JOB} pushes before it has checked the image")
        for line in runs[pushed].split("\n"):
            if "docker push" in line and not re.search(r'docker push "\$\{IMAGE\}:', line):
                problems.append(f"{IMAGE_JOB} pushes something other than ${{IMAGE}}: {line.strip()}")
        body = runs[pushed]
        gate = body.find('if [ "$move_latest" = yes ]')
        if gate < 0 or body.find('docker push "${IMAGE}:latest"') < gate or body.find('docker tag') < gate:
            problems.append(f"{IMAGE_JOB} moves latest without asking whether this tag is PyPI's newest release")
        if 'info"]["version"]' not in body or "pypi.org/pypi/sunglasses/json" not in body:
            problems.append(f"{IMAGE_JOB} must read PyPI's newest release before it pushes")
        if body.find("pypi.org/pypi/sunglasses/json") > body.find('docker push "${IMAGE}:${VERSION}"'):
            problems.append(f"{IMAGE_JOB} pushes the version before it has read PyPI's newest release")
    # every run step stops on the first error; the closing report is the one step that may not
    for r in [r for r in runs[:-1] if r]:
        lines = [ln.strip() for ln in r.split("\n") if ln.strip() and not ln.strip().startswith("#")]
        if not lines or lines[0] != "set -euo pipefail" or re.search(r"\|\|\s*(true|:)\s*$|;\s*true|set \+e", r, re.M):
            problems.append(f"{IMAGE_JOB} has a run step that can pass when a command fails: it must start with set -euo pipefail and never swallow a result")
            break
    closing = steps[-1] if steps else {}
    for s in steps[:-1]:
        if re.search(r"always\(\)|failure\(\)|cancelled\(\)|success\(\)", str((s or {}).get("if") or "")):
            problems.append(f"{IMAGE_JOB} has a step with its own failure condition: {(s or {}).get('name')!r}")
    if "failure()" not in str(closing.get("if") or "") or "::error::" not in (closing.get("run") or ""):
        problems.append(f"{IMAGE_JOB} must end with a step that runs when any earlier step failed and writes an ::error:: annotation")
    return problems


def check_dockerfile(text):
    problems = []
    froms = re.findall(r"^FROM\s+(\S+)", text, re.M)
    if len(froms) != 1 or not re.search(r"@sha256:[0-9a-f]{64}$", froms[0]):
        problems.append(f"the image must have one FROM, pinned by digest, found {froms}")
    if not re.search(r"pip install\b[^\n]*--require-hashes\b", text):
        problems.append("pip must run in hash-checking mode (--require-hashes)")
    if re.search(r"pip install\b(?![^\n]*-r )[^\n]*sunglasses", text):
        problems.append("the package must come from the hash-checked requirements file, not from a name on the command line")
    users = re.findall(r"^USER\s+(\S+)", text, re.M)
    if not users or users[-1] in ("root", "0"):
        problems.append(f"the image must end as a user that is not root, found {users}")
    if not re.search(r'^ENTRYPOINT\s+\["sunglasses"\]\s*$', text, re.M):
        problems.append('the entrypoint must be ["sunglasses"]')
    if re.search(r"^COPY\s+(?!requirements\.txt\b)", text, re.M) or re.search(r"^ADD\b", text, re.M):
        problems.append("nothing but requirements.txt may be copied in, and ADD is not used")
    return problems


def test_the_workflow_has_a_sound_image_job():
    assert check_image(load()) == []


def test_the_image_job_comes_after_the_upload_and_nothing_waits_for_it():
    jobs = load()["jobs"]
    assert jobs[IMAGE_JOB]["needs"] == PUBLISH
    assert not [j for j, spec in jobs.items() if IMAGE_JOB in ([spec.get("needs")] if isinstance(spec.get("needs"), str) else spec.get("needs") or [])]


def test_the_image_job_holds_a_read_and_a_package_write_and_nothing_else():
    jobs = load()["jobs"]
    assert jobs[IMAGE_JOB]["permissions"] == {"contents": "read", "packages": "write"}
    assert [j for j, s in jobs.items() if "packages" in (s.get("permissions") or {})] == [IMAGE_JOB]


def test_the_image_job_cannot_turn_the_release_run_red():
    assert load()["jobs"][IMAGE_JOB]["continue-on-error"] is True


def test_the_release_dockerfile_is_sound():
    assert check_dockerfile(DOCKERFILE.read_text()) == []


def _istep(doc, needle):
    return next(s for s in doc["jobs"][IMAGE_JOB]["steps"] if needle in (s.get("run") or ""))


def _iproblems(fn):
    return check_image(_mut(fn))


def _dproblems(old, new):
    text = DOCKERFILE.read_text()
    assert old in text, old
    return check_dockerfile(text.replace(old, new, 1))


@pytest.mark.parametrize("name,fn,needle", [
    ("an absent job", lambda d: d["jobs"].pop(IMAGE_JOB), "job is absent"),
    ("the PyPI prerequisite is dropped", lambda d: d["jobs"][IMAGE_JOB].pop("needs"), "must need pypi"),
    ("the PyPI prerequisite is another job", lambda d: d["jobs"][IMAGE_JOB].update(needs="build"), "must need pypi"),
    ("a wider permission", lambda d: d["jobs"][IMAGE_JOB]["permissions"].update({"contents": "write"}), "must ask for contents: read and packages: write and nothing else"),
    ("an identity token", lambda d: d["jobs"][IMAGE_JOB]["permissions"].update({"id-token": "write"}), "must ask for contents: read and packages: write and nothing else"),
    ("no package write", lambda d: d["jobs"][IMAGE_JOB]["permissions"].pop("packages"), "must ask for contents: read and packages: write and nothing else"),
    ("the package write on another job", lambda d: d["jobs"]["sbom"]["permissions"].update({"packages": "write"}), "has a packages permission"),
    ("the job can fail quietly", lambda d: d["jobs"][IMAGE_JOB].pop("continue-on-error"), "must set continue-on-error: true on the job"),
    ("a step can fail quietly", lambda d: d["jobs"][IMAGE_JOB]["steps"][2].update({"continue-on-error": True}), "has a step with continue-on-error"),
    ("another job waits for it", lambda d: d["jobs"]["release-assets"].update(needs=["build", "sbom", IMAGE_JOB]), "must not wait for the image"),
    ("the whole job runs after a failed upload", lambda d: d["jobs"][IMAGE_JOB].update({"if": "always()"}), "runs after a failed publish"),
    ("another image name", lambda d: d["jobs"][IMAGE_JOB]["env"].update(IMAGE="docker.io/someone/sunglasses"), "must name the image ghcr.io/sunglasses-dev/sunglasses"),
    ("an unpinned action", lambda d: d["jobs"][IMAGE_JOB]["steps"][0].update(uses="actions/checkout@v5"), "uses an unpinned action"),
    ("a stored secret", lambda d: _istep(d, "docker login").setdefault("env", {}).update(T="${{ secrets.REGISTRY_TOKEN }}"), "must not use a stored secret"),
    ("an expression in a run line", lambda d: _istep(d, "docker login").update(run=_istep(d, "docker login")["run"] + "\n# ${{ github.event.head_commit.message }}"), "Actions expression in a run line"),
    ("every variable is printed", lambda d: _istep(d, "docker login").update(run=_istep(d, "docker login")["run"].replace("set -euo pipefail\n", "set -euo pipefail\nprintenv\n")), "may print a credential"),
    ("the comparison with PyPI is gone", lambda d: d["jobs"][IMAGE_JOB]["steps"].pop(3), "never compares PyPI's hash"),
    ("a different PyPI hash does not stop the job", lambda d: _istep(d, "remote_hash").update(run=_istep(d, "remote_hash")["run"].replace("exit 1; }\n", "true; }\n", 1)), "does not stop when PyPI's hash"),
    ("the comparison is against another file", lambda d: _istep(d, "remote_hash").update(run=_istep(d, "remote_hash")["run"].replace('sha256sum "dist/', 'sha256sum "other/')), "something other than the wheel in dist/"),
    ("the comparison never gives up", lambda d: _istep(d, "remote_hash").update(run=_istep(d, "remote_hash")["run"].replace("-ge 5", "-ge 500")), "does not give up on a PyPI answer"),
    ("the build comes before the comparison", lambda d: d["jobs"][IMAGE_JOB]["steps"].insert(3, d["jobs"][IMAGE_JOB]["steps"].pop(4)), "builds the image before it has compared"),
    ("the hash comes from PyPI", lambda d: _istep(d, "--hash=sha256:").update(run=_istep(d, "--hash=sha256:")["run"].replace('digest="$(sha256sum "$wheel" | cut -d\' \' -f1)"', 'digest="$(curl -s https://pypi.org/pypi/sunglasses/json)"')), "reads a hash or a file from PyPI"),
    ("the hash is not taken from dist", lambda d: _istep(d, "--hash=sha256:").update(run=_istep(d, "--hash=sha256:")["run"].replace("sha256sum", "echo")), "must write the hash of the wheel in dist/"),
    ("the build uses a layer cache", lambda d: _istep(d, "docker build").update(run=_istep(d, "docker build")["run"].replace("--no-cache ", "")), "builds with a layer cache"),
    ("the build never gives up", lambda d: _istep(d, "docker build").update(run=_istep(d, "docker build")["run"].replace('-ge 5', '-ge 500')), "does not give up on a build"),
    ("no build", lambda d: _istep(d, "docker build").update(run="echo skipped"), "never builds the image"),
    ("no check of the version", lambda d: _istep(d, "--entrypoint id").update(run=_istep(d, "--entrypoint id")["run"].replace("--version", "--help")), "never checks the image's version"),
    ("no check of the user", lambda d: _istep(d, "--entrypoint id").update(run=_istep(d, "--entrypoint id")["run"].replace("--entrypoint id", "--entrypoint echo")), "does not check that the image runs as an unprivileged user"),
    ("no check of the MCP handshake", lambda d: _istep(d, "--entrypoint id").update(run=_istep(d, "--entrypoint id")["run"].replace("scan_text", "x")), "does not check the MCP handshake"),
    ("the login is not through stdin", lambda d: _istep(d, "docker login").update(run='docker login ghcr.io --username "$GITHUB_ACTOR" --password "$GITHUB_TOKEN"'), "must log in to ghcr.io with --password-stdin"),
    ("the login is to another registry", lambda d: _istep(d, "docker login").update(run=_istep(d, "docker login")["run"].replace("ghcr.io", "docker.io")), "must log in to ghcr.io with --password-stdin"),
    ("no login", lambda d: _istep(d, "docker login").update(run="echo skipped"), "never logs in to the registry"),
    ("the push comes before the check", lambda d: d["jobs"][IMAGE_JOB]["steps"].insert(3, d["jobs"][IMAGE_JOB]["steps"].pop(-2)), "pushes before it has"),
    ("the login comes before the check", lambda d: d["jobs"][IMAGE_JOB]["steps"].insert(5, d["jobs"][IMAGE_JOB]["steps"].pop(6)), "logs in before it has checked the image"),
    ("no push", lambda d: _istep(d, "docker push").update(run="echo skipped"), "never pushes the image"),
    ("no concurrency group", lambda d: d["jobs"][IMAGE_JOB].pop("concurrency"), "must run one at a time across release runs"),
    ("the group cancels a running image job", lambda d: d["jobs"][IMAGE_JOB]["concurrency"].update({"cancel-in-progress": True}), "must run one at a time across release runs"),
    ("another group name", lambda d: d["jobs"][IMAGE_JOB]["concurrency"].update({"group": "x"}), "must run one at a time across release runs"),
    ("one label is gone", lambda d: _istep(d, "docker build").update(run=_istep(d, "docker build")["run"].replace('--label "org.opencontainers.image.licenses=MIT" \\\n', "")), "must label the image"),
    ("the license label says another license", lambda d: _istep(d, "docker build").update(run=_istep(d, "docker build")["run"].replace("licenses=MIT", "licenses=GPL")), "must label the image"),
    ("the version label is the tag", lambda d: _istep(d, "docker build").update(run=_istep(d, "docker build")["run"].replace("image.version=${VERSION}", "image.version=latest")), "must label the image"),
    ("the MCP check searches for a word", lambda d: _istep(d, "--entrypoint id").update(run=_istep(d, "--entrypoint id")["run"].replace("python3 -", "grep -q scan_text; python3 -")), "not search the output for a word"),
    ("a docker run is compared inside a test", lambda d: _istep(d, "--entrypoint id").update(run=_istep(d, "--entrypoint id")["run"].replace('reported="$(docker run --rm "${IMAGE}:${VERSION}" --version)" || { echo "::error::the image did not run its version command"; exit 1; }\n[ "$reported"', '[ "$(docker run --rm "${IMAGE}:${VERSION}" --version)"')), "hides a failed run"),
    ("latest moves for every tag", lambda d: _istep(d, "docker push").update(run=_istep(d, "docker push")["run"].replace('if [ "$move_latest" = yes ]', 'if true')), "moves latest without asking"),
    ("latest is pushed before the question", lambda d: _istep(d, "docker push").update(run='docker tag "${IMAGE}:${VERSION}" "${IMAGE}:latest"\ndocker push "${IMAGE}:latest"\n' + _istep(d, "docker push")["run"]), "moves latest without asking"),
    ("a push of another name", lambda d: _istep(d, "docker push").update(run=_istep(d, "docker push")["run"] + '\ndocker push docker.io/x/y:1'), "pushes something other than"),
    ("a step does not stop on an error", lambda d: _istep(d, "docker build").update(run=_istep(d, "docker build")["run"].replace("set -euo pipefail\n", "")), "can pass when a command fails"),
    ("a result is swallowed", lambda d: _istep(d, "docker push").update(run=_istep(d, "docker push")["run"] + "\ndocker push x || true"), "can pass when a command fails"),
    ("the annotation step is removed", lambda d: d["jobs"][IMAGE_JOB]["steps"].pop(), "must end with a step"),
    ("the annotation step runs on success only", lambda d: d["jobs"][IMAGE_JOB]["steps"][-1].update({"if": "success()"}), "must end with a step"),
    ("a step runs after a failure", lambda d: _istep(d, "docker push").update({"if": "always()"}), "own failure condition"),
])
def test_each_guard_of_the_image_job_has_a_control_that_names_it(name, fn, needle):
    problems = _iproblems(fn)
    assert any(needle in p for p in problems), (name, problems)


@pytest.mark.parametrize("name,old,new,needle", [
    ("the base is pinned by a tag only", "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016", "python:3.12-slim", "pinned by digest"),
    ("the base digest is short", "@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016", "@sha256:5b5fe805", "pinned by digest"),
    ("pip does not check hashes", "--require-hashes ", "", "hash-checking mode"),
    ("the package is named on the command line", "pip install --require-hashes -r /tmp/requirements.txt", "pip install --require-hashes sunglasses", "hash-checked requirements file"),
    ("the user is root", "USER sunglasses", "USER root", "not root"),
    ("the entrypoint is another command", 'ENTRYPOINT ["sunglasses"]', 'ENTRYPOINT ["python"]', 'must be ["sunglasses"]'),
    ("a source tree is copied in", "COPY requirements.txt /tmp/requirements.txt", "COPY . /src\nCOPY requirements.txt /tmp/requirements.txt", "nothing but requirements.txt"),
])
def test_each_guard_of_the_release_dockerfile_has_a_control_that_names_it(name, old, new, needle):
    assert any(needle in p for p in _dproblems(old, new)), (name, _dproblems(old, new))


def test_the_unmutated_document_is_the_control_for_the_image_rules():
    assert check_image(copy.deepcopy(load())) == [] and check_dockerfile(DOCKERFILE.read_text()) == []


# ── the check and the push of the image job, run for real with a stand-in for docker, curl and sleep ──
import json
import os
import stat
import subprocess

_DOCKER_STUB = """#!/bin/bash
echo "$*" >> "$STUB_LOG"
case "$*" in
  *"--entrypoint id"*) printf '%s\\n' "$STUB_UID_OUT"; exit "${STUB_UID_RC:-0}";;
  *"-i --rm"*) cat > /dev/null; [ -n "${STUB_MCP_FILE:-}" ] && cat "$STUB_MCP_FILE"; exit "${STUB_MCP_RC:-0}";;
  *"--version"*) printf '%s\\n' "$STUB_VERSION_OUT"; exit "${STUB_VERSION_RC:-0}";;
  inspect*) echo "ghcr.io/sunglasses-dev/sunglasses@sha256:abc";;
  *) exit "${STUB_PUSH_RC:-0}";;
esac
"""
_CURL_STUB = """#!/bin/bash
echo "curl $*" >> "$STUB_LOG"
[ "${STUB_CURL_RC:-0}" = 0 ] || exit "$STUB_CURL_RC"
if [ -n "${STUB_PYPI_SEQ:-}" ] && [ -s "$STUB_PYPI_SEQ" ]; then
  v="$(head -1 "$STUB_PYPI_SEQ")"; tail -n +2 "$STUB_PYPI_SEQ" > "$STUB_PYPI_SEQ.tmp"; mv "$STUB_PYPI_SEQ.tmp" "$STUB_PYPI_SEQ"
  printf '{"info": {"version": "%s"}}' "$v"
else
  cat "$STUB_PYPI_FILE"
fi
"""
_SLEEP_STUB = "#!/bin/bash\nexit 0\n"

GOOD_REPLIES = (json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}}) + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "scan_text"}, {"name": "scan_file"}]}}) + "\n")


def _run_image_step(tmp_path, needle, **env):
    script = _istep(load(), needle)["run"]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name, body in (("docker", _DOCKER_STUB), ("curl", _CURL_STUB), ("sleep", _SLEEP_STUB)):
        f = bin_dir / name
        f.write_text(body)
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    (tmp_path / "step.sh").write_text(script)
    log = tmp_path / "calls.log"
    log.write_text("")
    summary = tmp_path / "summary.md"
    summary.write_text("")
    mcp = tmp_path / "mcp.out"
    mcp.write_text(env.pop("mcp", GOOD_REPLIES))
    pypi = tmp_path / "pypi.json"
    pypi.write_text(json.dumps({"info": {"version": env.pop("newest", "0.6.37")}}))
    sequence = env.pop("sequence", None)
    seq = tmp_path / "pypi.seq"
    if sequence:
        seq.write_text("".join(v + "\n" for v in sequence))
        env["STUB_PYPI_SEQ"] = str(seq)
    full = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "GITHUB_REF_NAME": "v0.6.37", "IMAGE": "ghcr.io/sunglasses-dev/sunglasses",
            "GITHUB_STEP_SUMMARY": str(summary), "STUB_LOG": str(log), "STUB_MCP_FILE": str(mcp), "STUB_PYPI_FILE": str(pypi),
            "STUB_VERSION_OUT": "sunglasses 0.6.37", "STUB_UID_OUT": "10001"}
    full.update({k: str(v) for k, v in env.items()})
    done = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(tmp_path / "step.sh")], env=full, capture_output=True, text=True, timeout=60)
    return done, log.read_text(), summary.read_text()


def _replies(*messages):
    return "".join(json.dumps(m) + "\n" for m in messages)


_R1 = {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}}
_R2 = {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "scan_text"}]}}


@pytest.mark.parametrize("name,env,passes", [
    ("everything is right", {}, True),
    ("the version command fails but prints the right version", {"STUB_VERSION_RC": 1}, False),
    ("the version is another one", {"STUB_VERSION_OUT": "sunglasses 0.6.36"}, False),
    ("the user command fails but prints the right id", {"STUB_UID_RC": 1}, False),
    ("the image runs as root", {"STUB_UID_OUT": "0"}, False),
    ("the MCP command fails but printed good replies", {"STUB_MCP_RC": 1}, False),
    ("the tool list holds the word in an error reply", {"mcp": _replies(_R1, {"jsonrpc": "2.0", "id": 2, "error": {"code": -32603, "message": "scan_text unavailable"}})}, False),
    ("the tool list is empty", {"mcp": _replies(_R1, {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}})}, False),
    ("only the tool list answers", {"mcp": _replies(_R2)}, False),
    ("the handshake answers with an error", {"mcp": _replies({"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": "no"}}, _R2)}, False),
    ("the tool is named something longer", {"mcp": _replies(_R1, {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "scan_text_extra"}]}})}, False),
    ("the replies are not JSON", {"mcp": "scan_text\n"}, False),
    ("an error reply comes first and a good one after it, for the same id", {"mcp": _replies(_R1, {"jsonrpc": "2.0", "id": 2, "error": {"code": -32603, "message": "scan_text unavailable"}}, _R2)}, False),
    ("the same id is answered twice with good replies", {"mcp": _replies(_R1, _R2, _R2)}, False),
    ("the replies come in the other order", {"mcp": _replies(_R2, _R1)}, True),
    ("neither reply carries the JSON-RPC version", {"mcp": _replies({"id": 1, "result": {}}, {"id": 2, "result": {"tools": [{"name": "scan_text"}]}})}, False),
    ("the second reply has no JSON-RPC version", {"mcp": _replies(_R1, {"id": 2, "result": {"tools": [{"name": "scan_text"}]}})}, False),
    ("the first reply holds an empty result", {"mcp": _replies({"jsonrpc": "2.0", "id": 1, "result": {}}, _R2)}, False),
    ("the protocol version is empty", {"mcp": _replies({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": ""}}, _R2)}, False),
    ("the protocol version is a number", {"mcp": _replies({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 20241105}}, _R2)}, False),
    ("a notification between the replies", {"mcp": _replies(_R1, {"jsonrpc": "2.0", "method": "notifications/message", "params": {}}, _R2)}, True),
    ("the tool name is in a description only", {"mcp": _replies(_R1, {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "other", "description": "scan_text"}]}})}, False),
])
def test_the_check_before_the_push_passes_only_on_a_clean_image(tmp_path, name, env, passes):
    done, calls, _ = _run_image_step(tmp_path, "--entrypoint id", **env)
    assert (done.returncode == 0) is passes, (name, done.returncode, done.stdout, done.stderr)
    if not passes:
        assert "::error::" in done.stdout, (name, done.stdout)


def expected_reads(env, newest):
    """How many times the step asks PyPI: once when the first answer decides, up to five while PyPI still names an older release."""
    if env.get("STUB_CURL_RC"):
        return 1
    answers = env.get("sequence") or [newest] * 5
    for n, version in enumerate(answers[:5], start=1):
        if tuple(map(int, version.split("."))) >= (0, 6, 37):
            return n
    return 5


@pytest.mark.parametrize("name,newest,env,pushes,moves_latest,passes", [
    ("this tag is the newest release", "0.6.37", {}, ["0.6.37"], True, True),
    ("a newer release exists, an old tag is run again", "0.6.38", {}, ["0.6.37"], False, True),
    ("PyPI cannot be read", "0.6.37", {"STUB_CURL_RC": 22}, [], False, False),
    ("PyPI keeps naming an older release", "0.6.36", {}, [], False, False),
    ("the first push fails", "0.6.37", {"STUB_PUSH_RC": 1}, ["0.6.37"], False, False),
    ("one stale answer, then this release", "0.6.37", {"sequence": ["0.6.36", "0.6.37"]}, ["0.6.37"], True, True),
    ("four stale answers, then this release", "0.6.37", {"sequence": ["0.6.36"] * 4 + ["0.6.37"]}, ["0.6.37"], True, True),
    ("one stale answer, then a newer release", "0.6.37", {"sequence": ["0.6.36", "0.6.38"]}, ["0.6.37"], False, True),
])
def test_latest_moves_only_when_the_tag_is_pypis_newest_release(tmp_path, name, newest, env, pushes, moves_latest, passes):
    done, calls, summary = _run_image_step(tmp_path, "docker push", newest=newest, **env)
    assert (done.returncode == 0) is passes, (name, done.returncode, done.stdout, done.stderr)
    reads = sum(1 for l in calls.splitlines() if l.startswith("curl "))
    assert reads == expected_reads(env, newest), (name, reads, calls)
    pushed = [l.split(":")[-1] for l in calls.splitlines() if l.startswith("push ")]
    assert pushed == pushes + (["latest"] if moves_latest else []), (name, calls)
    assert ("tag " in calls) is moves_latest, (name, calls)
    if passes and not moves_latest:
        assert "latest was not moved" in summary, summary
    if passes and moves_latest:
        assert "as 0.6.37 and latest" in summary, summary
