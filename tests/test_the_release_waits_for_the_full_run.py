"""The release gate waits for the full run to end, and only waits: the certification script decides, as before.

The two real scripts run one after the other, as in release.yml, through a `gh` stand-in that plays a list of made replies,
one per look (synthetic, not downloaded from GitHub).
"""
import json
import os
import pathlib
import subprocess
import sys

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
WAIT = ROOT / "scripts" / "wait_for_release_certification.py"
CERTIFY = ROOT / "scripts" / "require_release_certification.py"
SHA = "7764e2287347027b23bc2c4fcb7622ad22c3f83b"
OTHER = "7764e22ba1f3c8204dcc13723015cb026e8472da"            # the same first seven characters
LEGS = ["classify", "coverage", "certify"] + [f"fast ({k})" for k in range(1, 5)] + [
    f"integrity (3.{v}, {s})" for v in range(9, 15) for s in (1, 2, 3, 4)]

SHIM = """#!%s
import json, pathlib, sys
here = pathlib.Path(__file__).resolve().parent
looks = json.loads((here / "looks.json").read_text())
args = sys.argv[1:]
n = int((here / "n").read_text())
if args[:2] == ["run", "list"]:
    assert args[args.index("--commit") + 1] == "%s"          # asked by commit: a red run cannot fall off a list of the newest runs
    n += 1
    (here / "n").write_text(str(n))
look = looks[min(n, len(looks)) - 1]
if look is None:
    print("HTTP 502", file=sys.stderr); raise SystemExit(1)
if args[:2] == ["run", "list"]:
    print(json.dumps([{k: v for k, v in r.items() if k != "jobs"} for r in look]))
elif args[:2] == ["run", "view"]:
    print(json.dumps(next(r for r in look if str(r["databaseId"]) == args[2])))
else:
    raise SystemExit("unexpected gh call: %%r" %% (args,))
"""


def run(number, conclusion=None, bad=None, sha=SHA, event="push"):
    """One made run: ended with `conclusion`, or still going; `bad` names a job that did not pass."""
    if conclusion == "cancelled":          # as GitHub writes it: what had not ended is cancelled, and the two jobs that sum up fail
        jobs = [{"name": n, "status": "completed", "startedAt": "2026-12-28T10:00:00Z", "completedAt": "2026-12-28T10:40:00Z",
                 "conclusion": "failure" if n in ("coverage", "certify", bad) else "success" if n == "classify" else "cancelled"} for n in LEGS]
        return {"databaseId": number, "headSha": sha, "status": "completed", "conclusion": conclusion, "event": event, "jobs": jobs}
    jobs = [{"name": n, "status": "completed", "conclusion": "failure" if n == bad else "success"} if conclusion or i < 9 or n == bad
            else {"name": n, "status": "in_progress", "conclusion": ""} for i, n in enumerate(LEGS)]
    return {"databaseId": number, "headSha": sha, "status": "completed" if conclusion else "in_progress",
            "conclusion": conclusion or "", "event": event, "jobs": jobs}


GOING, GREEN = run(1), run(1, "success")


@pytest.fixture
def release(tmp_path):
    shim = tmp_path / "gh"
    shim.write_text(SHIM % (sys.executable, SHA))
    shim.chmod(0o755)
    env = dict(os.environ, PATH=str(tmp_path) + os.pathsep + os.environ["PATH"])

    def play(looks, minutes="1", sha=SHA):
        """(what the wait said, what the certification said or None when the wait refused, looks taken)"""
        (tmp_path / "looks.json").write_text(json.dumps(looks))
        (tmp_path / "n").write_text("0")
        w = subprocess.run([sys.executable, str(WAIT), sha, "--minutes", minutes, "--poll-seconds", "0.01"],
                           capture_output=True, text=True, env=env, timeout=120)
        n = int((tmp_path / "n").read_text())
        c = subprocess.run([sys.executable, str(CERTIFY), sha], capture_output=True, text=True, env=env, timeout=60) \
            if w.returncode == 0 else None
        return w, c, n
    return play


def test_a_run_that_is_still_going_is_waited_for_and_then_certified(release):
    w, c, n = release([[GOING], [GOING], [GOING], [GREEN]])
    assert (w.returncode, n) == (0, 4), w.stderr
    assert c.returncode == 0 and "RELEASE CERTIFIED" in c.stdout, c.stderr
    assert "CERTIFIED" not in w.stdout                                       # the wait itself never says so


def test_a_run_that_has_ended_is_not_waited_for(release):
    w, c, n = release([[GREEN]])
    assert (w.returncode, n, c.returncode) == (0, 1, 0)


@pytest.mark.parametrize("end", ["failure", "cancelled", "timed_out", "stale"])
def test_a_run_that_ends_without_passing_is_refused_by_the_certification(release, end):
    w, c, _ = release([[GOING], [run(1, end)]])
    assert w.returncode == 0 and c.returncode == 2, (w.stderr, c.stdout)
    assert end in c.stderr


def test_a_cancelled_run_is_no_verdict_beside_a_green_one(release):
    for looks in ([[run(2, "cancelled"), GREEN]], [[GREEN, run(2, "cancelled")]], [[run(2, "cancelled"), GOING], [run(2, "cancelled"), GREEN]]):
        w, c, n = release(looks)
        assert (w.returncode, n) == (0, len(looks)) and c.returncode == 0, (w.stderr, c.stderr)
        assert "run 1," in c.stdout


@pytest.mark.parametrize("red", [run(2, "failure", bad="integrity (3.10, 4)"), run(2, "cancelled", bad="integrity (3.10, 4)"), run(2, bad="integrity (3.10, 4)")],
                         ids=["ended", "cancelled_after_it", "still_going"])
def test_a_failed_test_job_in_any_run_of_the_commit_refuses_beside_a_green_one(release, red):
    for runs in ([red, GREEN], [GREEN, red]):
        w, c, _ = release([runs])
        assert w.returncode == 2 or c.returncode == 2, c.stdout
        assert "run 2" in (w.stderr + (c.stderr if c else ""))


def test_a_job_stopped_at_its_own_time_limit_is_a_failure_and_one_stopped_before_is_not(release):
    hung = run(2, "cancelled")
    leg = next(j for j in hung["jobs"] if j["name"] == "integrity (3.9, 1)")
    leg["completedAt"] = "2026-12-28T16:00:05Z"
    _, c, _ = release([[GREEN, hung]])
    assert c.returncode == 2 and "integrity (3.9, 1)" in c.stderr
    leg["completedAt"] = "2026-12-28T15:50:00Z"
    _, c, _ = release([[GREEN, hung]])
    assert c.returncode == 0, c.stderr


def test_the_time_limits_are_those_of_the_workflow():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from require_release_certification import JOB_LIMITS, SUMMARY_JOBS
    finally:
        sys.path.pop(0)
    jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "pattern-integrity.yml").read_text(encoding="utf-8"))["jobs"]
    assert JOB_LIMITS == {n: j["timeout-minutes"] for n, j in jobs.items() if n not in SUMMARY_JOBS}


def test_a_pull_request_s_run_never_certifies_and_does_not_end_the_wait(release):
    pr = run(2, "success", event="pull_request")
    w, c, _ = release([[pr]])
    assert c.returncode == 2 and "tests another tree" in c.stderr
    w, c, n = release([[pr, GOING], [pr, GREEN]])
    assert (w.returncode, n) == (0, 2) and "run 1," in c.stdout, c.stderr


def test_the_same_run_green_after_its_failed_jobs_ran_again_certifies(release):
    _, c, _ = release([[run(1, "failure", bad="fast (2)")]])
    assert c.returncode == 2
    _, c, _ = release([[GREEN]])
    assert c.returncode == 0, c.stderr


def test_an_ended_run_with_a_missing_leg_is_still_refused(release):
    short = run(1, "success")
    short["jobs"] = [j for j in short["jobs"] if j["name"] != "integrity (3.9, 1)"]
    _, c, _ = release([[GOING], [short]])
    assert c.returncode == 2 and "23 legs ran" in c.stderr


def test_no_run_at_all_is_refused_at_once(release):
    for looks in ([[]], [[run(1, "success", sha=OTHER)]]):
        w, _, n = release(looks)
        assert (w.returncode, n) == (2, 1) and "no pattern-integrity run exists" in w.stderr


def test_a_job_that_already_failed_ends_the_wait_and_is_named(release):
    w, _, n = release([[GOING], [run(1, bad="integrity (3.10, 3)")]])
    assert (w.returncode, n) == (2, 2) and "integrity (3.10, 3)" in w.stderr


def test_a_second_run_does_not_outwait_a_failed_one(release):
    w, _, n = release([[run(2, bad="integrity (3.10, 3)"), GOING]])
    assert (w.returncode, n) == (2, 1) and "run 2" in w.stderr


def test_the_limit_is_a_refusal(release):
    w, _, n = release([[GOING]], minutes="0.02")
    assert w.returncode == 2 and n > 1 and "have not ended after 0.02 minutes" in w.stderr


def test_a_short_failure_of_the_api_is_waited_out_and_a_long_one_is_refused(release):
    w, c, n = release([[GOING], None, None, [GREEN]])
    assert (w.returncode, n, c.returncode) == (0, 4, 0)
    w, _, n = release([[GOING], None])
    assert (w.returncode, n) == (2, 6) and "HTTP 502" in w.stderr


@pytest.mark.parametrize("short", [SHA[:7], SHA[:39], ""])
def test_only_a_full_commit_id_is_watched(release, short):
    w, _, n = release([[GREEN]], sha=short)
    assert (w.returncode, n) == (2, 0)


def test_the_release_waits_first_and_certifies_after_and_nothing_is_built_before():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    runs = [s.get("run", "") for s in wf["jobs"]["gate"]["steps"]]
    wait = next(i for i, r in enumerate(runs) if "wait_for_release_certification.py" in r)
    certify = next(i for i, r in enumerate(runs) if "require_release_certification.py" in r)
    assert certify == wait + 1 == len(runs) - 1
    assert not any(s.get("continue-on-error") or "if" in s for s in wf["jobs"]["gate"]["steps"])
    limit = float(runs[wait].split("--minutes")[1].split()[0])
    assert limit + 15 <= wf["jobs"]["gate"]["timeout-minutes"] <= 360          # the named limit speaks first, inside GitHub's own six hours
    assert wf["jobs"]["build"]["needs"] == "gate"
