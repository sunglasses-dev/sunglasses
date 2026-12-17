"""The scan-speed slots sit in README.md and the hook-speed slots in docs/firewall.md; one run fills both.

The fill step used to take one file and refuse when a slot was not in it, so it could not fill
a README whose hook lines had moved to docs/firewall.md. These tests pin the two-file run: every
slot is written in the file that holds it, a slot in neither file is a refusal that writes
nothing, a marker left in either file is a refusal, and a run on one file still behaves as before.
"""
import copy
import importlib.util
import json
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("fill_slots_two", REPO / "tools" / "fill_readme_scan_slots.py")
fill_slots = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fill_slots)

STATS = {
    "scan_speed": {
        "quickstart_input_chars": 38, "quickstart_median_ms": 0.4, "attack_corpus_n": 120, "attack_median_ms": 2.3,
        "document_corpus_n": 9, "document_median_bytes": 21000, "document_median_ms": 61, "throughput_kb_per_sec": 340,
    },
    "scan_speed_provenance": "Measured by the generator on the released package.",
    "hook_speed": {
        "hook_lane_off_min_ms": 31.8, "hook_lane_on_min_ms": 100.5, "python_start_min_ms": 22.8, "repeats": 15,
        "version": "0.6.20", "measured_on": {"machine": "arm64", "system": "Darwin 27.0.0"},
        "measured_at": "2026-11-09T07:44:36-08:00",
    },
}
README_TEXT = """\
| Scan latency, short input (@@SCAN_SHORT_CHARS@@ chars) | ~@@SCAN_SHORT_MS@@ ms |
| Scan latency, typical attack string (median of @@SCAN_ATTACK_N@@) | ~@@SCAN_ATTACK_MS@@ ms |
| Scan latency, real README (median of @@SCAN_DOC_N@@, median size @@SCAN_DOC_BYTES@@ bytes) | ~@@SCAN_DOC_MS@@ ms |
| Sustained throughput | ~@@SCAN_KBPS@@ KB/sec, single threaded |
Reproduce with `python3 tools/gen_perf_stats.py`. @@SCAN_PROVENANCE@@ Your hardware will differ.
"""
FIREWALL_TEXT = """\
About @@LANE_OFF_MS@@ ms per tool call with the pattern lane off and about @@LANE_ON_MS@@ ms with it on
(min of @@REPEATS@@ runs, measured on @@VERSION@@, @@DATE@@, on @@MACHINE_CLASS@@; bare Python
startup is @@PY_START_MS@@ ms of that).
"""
SCAN_SLOTS = {s for s, v in fill_slots.SLOTS.items() if v[0][0] != "hook_speed"}
HOOK_SLOTS = {s for s, v in fill_slots.SLOTS.items() if v[0][0] == "hook_speed"}


def _markers(text):
    return {slot for slot in fill_slots.SLOTS if slot in text}


def test_the_two_texts_hold_every_slot_between_them_and_neither_holds_all():
    assert _markers(README_TEXT) == SCAN_SLOTS
    assert _markers(FIREWALL_TEXT) == HOOK_SLOTS
    assert SCAN_SLOTS | HOOK_SLOTS == set(fill_slots.SLOTS)


def test_one_file_alone_is_refused_because_it_cannot_hold_every_slot():
    for text in (README_TEXT, FIREWALL_TEXT):
        with pytest.raises(ValueError, match="not in the README"):
            fill_slots.fill(text, STATS)


def test_fill_files_writes_each_slot_in_the_file_that_holds_it():
    out = fill_slots.fill_files({"README.md": README_TEXT, "docs/firewall.md": FIREWALL_TEXT}, STATS)
    assert set(out) == {"README.md", "docs/firewall.md"}
    assert "~0.4 ms" in out["README.md"] and "~340 KB/sec" in out["README.md"]
    assert "About 32 ms per tool call" in out["docs/firewall.md"]
    assert "measured on 0.6.20, 2026-11-09, on an Apple silicon Mac" in out["docs/firewall.md"]
    for text in out.values():
        assert "@@" not in text
    # each file changed only on the lines that hold a slot
    for name, before in (("README.md", README_TEXT), ("docs/firewall.md", FIREWALL_TEXT)):
        assert len(out[name].splitlines()) == len(before.splitlines())


def test_fill_files_is_the_same_as_fill_when_one_file_holds_everything():
    whole = README_TEXT + FIREWALL_TEXT
    assert fill_slots.fill_files({"README": whole}, STATS)["README"] == fill_slots.fill(whole, STATS)


def test_a_slot_that_is_in_neither_file_is_a_refusal_naming_both():
    for slot in ("@@SCAN_KBPS@@", "@@LANE_ON_MS@@"):
        texts = {"README.md": README_TEXT.replace(slot, "x"), "docs/firewall.md": FIREWALL_TEXT.replace(slot, "x")}
        with pytest.raises(ValueError, match=r"is not in any of README\.md, docs/firewall\.md"):
            fill_slots.fill_files(texts, STATS)


def test_a_marker_left_in_either_file_is_a_refusal_naming_that_file():
    for name, extra in (("README.md", "@@SCAN_UNKNOWN@@"), ("docs/firewall.md", "@@HOOK_UNKNOWN@@")):
        texts = {"README.md": README_TEXT, "docs/firewall.md": FIREWALL_TEXT}
        texts[name] += extra + "\n"
        with pytest.raises(ValueError, match=f"left after filling in {name}"):
            fill_slots.fill_files(texts, STATS)


def test_a_bad_value_refuses_the_whole_run_and_the_inputs_are_not_changed():
    texts = {"README.md": README_TEXT, "docs/firewall.md": FIREWALL_TEXT}
    before = copy.deepcopy(texts)
    for path in (("scan_speed", "attack_median_ms"), ("hook_speed", "repeats")):
        bad = copy.deepcopy(STATS)
        node = bad
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = 0
        with pytest.raises(ValueError, match="not usable"):
            fill_slots.fill_files(texts, bad)
    assert texts == before


def _repo(tmp_path):
    (tmp_path / "docs").mkdir()
    readme, firewall = tmp_path / "README.md", tmp_path / "docs" / "firewall.md"
    readme.write_text(README_TEXT, encoding="utf-8")
    firewall.write_text(FIREWALL_TEXT, encoding="utf-8")
    stats = tmp_path / "stats.json"
    stats.write_text(json.dumps(STATS), encoding="utf-8")
    return readme, firewall, stats


def test_cli_fills_both_files_in_one_run_and_check_reads_both(tmp_path, capsys):
    readme, firewall, stats = _repo(tmp_path)
    args = ["--readme", str(readme), "--readme", str(firewall)]
    assert fill_slots.main(args + ["--check"]) == 1
    out = capsys.readouterr().out
    assert "README.md" in out and "firewall.md" in out
    assert fill_slots.main(args + ["--stats", str(stats)]) == 0
    assert "@@" not in readme.read_text(encoding="utf-8") + firewall.read_text(encoding="utf-8")
    assert fill_slots.main(args + ["--check"]) == 0


def test_cli_refusal_writes_neither_file(tmp_path, capsys):
    readme, firewall, stats = _repo(tmp_path)
    firewall.write_text(FIREWALL_TEXT.replace("@@LANE_ON_MS@@", "x"), encoding="utf-8")
    args = ["--readme", str(readme), "--readme", str(firewall), "--stats", str(stats)]
    assert fill_slots.main(args) == 1
    assert "refused" in capsys.readouterr().err
    assert readme.read_text(encoding="utf-8") == README_TEXT
    assert "@@LANE_OFF_MS@@" in firewall.read_text(encoding="utf-8")


def test_cli_refuses_the_same_file_twice_and_a_file_that_is_not_there(tmp_path, capsys):
    readme, firewall, stats = _repo(tmp_path)
    assert fill_slots.main(["--readme", str(readme), "--readme", str(readme), "--stats", str(stats)]) == 1
    assert fill_slots.main(["--readme", str(readme), "--readme", str(tmp_path / "gone.md"), "--stats", str(stats)]) == 1
    assert capsys.readouterr().err.count("refused") == 2
    assert readme.read_text(encoding="utf-8") == README_TEXT


def test_the_default_files_are_the_readme_and_the_firewall_page_of_this_repo():
    names = [f.relative_to(REPO).as_posix() for f in fill_slots.default_files()]
    assert names == ["README.md", "docs/firewall.md"]
