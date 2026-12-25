"""Split one full-suite run into N parts that together are exactly the whole suite.

A CI leg sets CI_SHARD="i/n" (for example "1/2"). The run still collects every
test, then keeps the ones whose FILE belongs to part i and reports the rest as
deselected. Because the split is made on what pytest collected, and not on a
file list written beside it, no test can fall between the parts and none can
run twice: the kept counts of the n parts add up to the collected count.

Assignment is by file, largest first, each file to the lighter part, so the
result depends only on the collected file names and the table below. The table
holds measured seconds for the files that dominate the slowest interpreter;
every other file counts as DEFAULT_COST. A new slow file only makes the parts
less even, it never makes the split wrong.

One file is the exception. tests/test_negation_cues_and_lists.py holds about
two fifths of all collected tests, and its measured seconds swing between runs
by a factor of four (1372 s to 6009 s on the same interpreter), so no file-sized
slot can be balanced against it. It is split by test instead: a test goes to
part crc32(node id) % n + 1. Both parts then carry about an equal share of it
whatever it costs, and its cost drops out of the balance.

The deal is made on the node id and not on the test's position in the
collection, on purpose. The two parts are collected in two separate jobs, and
the order tests are collected in is not the same in both (parametrize lists
built from a directory listing come back in a different order on each runner).
A position-based deal then gives two jobs two different answers and some tests
run in neither part; a deal on the id gives one answer however the list is
ordered.
"""
import os
import zlib

DEFAULT_COST = 7

# Seconds from run 51689129912 (head f0e1727168d8), Python 3.12, the four parts
# summed (setup + call + teardown per file, from pytest's per-test durations).
# Every file measured at 60 s or more is listed; DEFAULT_COST is the mean of the
# rest. Keys are collected paths, as pytest prints them. The negation file's
# entry is kept for the record only: SPLIT_BY_TEST takes it out of assign().
COST = {
    "tests/test_structural_validators.py": 1205,
    "tests/test_settings_validator.py": 1093,
    "tests/test_v056_matrix.py": 870,
    "tests/test_registry_redirect_validator.py": 858,
    "tests/test_negation_cues_and_lists.py": 846,
    "tests/test_environment_ast_validator.py": 710,
    "tests/test_grade_a_link_that_leaves_the_folder_is_not_read.py": 404,
    "tests/test_receiver_own_unfinished_scan.py": 386,
    "tests/test_grade_no_row_prints_a_value.py": 330,
    "tests/test_grade_every_pattern_time.py": 309,
    "tests/test_utf7_view.py": 309,
    "tests/test_grade_installed_packages_a_run_reaches.py": 296,
    "tests/test_grade_a_run_of_an_installed_package.py": 283,
    "tests/test_grade_every_printed_row_is_true.py": 274,
    "tests/test_page_step_faults.py": 263,
    "tests/test_benchmark_installed.py": 252,
    "tests/test_letter2_d_hook_path_is_read_from_the_project_folder.py": 238,
    "tests/test_benchmark_negatives_truth.py": 204,
    "tests/test_real_corpus_fp.py": 204,
    "tests/test_grade_a_big_data_file_a_program_reads_is_only_named.py": 201,
    "tests/test_pattern_perf_gate.py": 186,
    "tests/test_keyword_lane_reads_invisible_as_space.py": 174,
    "tests/test_extension_parity.py": 155,
    "tests/test_grade.py": 154,
    "tests/test_grade_a_script_hands_a_file_to_a_shell.py": 153,
    "tests/test_grade_run_on_open_fields.py": 150,
    "tests/test_gauntlet.py": 146,
    "tests/test_receiver_check.py": 144,
    "tests/test_grade_a_file_a_command_only_handles_is_not_run.py": 133,
    "tests/test_fault_after_the_grade.py": 131,
    "tests/test_api_response_siblings.py": 127,
    "tests/test_grade_wording_after_the_outside_round_27.py": 125,
    "tests/test_receiver_run_made_reasons.py": 123,
    "tests/proxy/test_poisoned_listing_end_to_end.py": 121,
    "tests/test_lab_b1_quadratic_whitespace_gate.py": 116,
    "tests/test_scan_repo_progress_and_dir.py": 112,
    "tests/test_grade_a_run_into_an_empty_submodule.py": 110,
    "tests/test_repair_v056.py": 106,
    "tests/test_grade_a_saved_download_reaches_a_shell_by_any_road.py": 105,
    "tests/test_grade_a_delete_below_a_personal_or_dot_folder_is_priced.py": 102,
    "tests/test_grade_scan_skip_names.py": 99,
    "tests/test_grade_an_unread_file_that_is_only_named_costs_nothing.py": 91,
    "tests/test_grade_sample_files_cost_nothing.py": 87,
    "tests/test_grade_checks.py": 87,
    "tests/test_receiver_scan_direction.py": 85,
    "tests/test_grade_make_and_npm_are_read_as_they_run.py": 84,
    "tests/test_grade_starters_run_on_open.py": 83,
    "tests/test_grade_a_picture_that_a_spread_or_an_import_brings_is_data.py": 82,
    "tests/proxy/test_artifact_review.py": 82,
    "tests/test_receiver_formula_pinned.py": 81,
    "tests/test_grade_a_github_key_to_an_own_git_server_is_a_line_to_look_at.py": 80,
    "tests/test_grade_agent_places.py": 75,
    "tests/proxy/test_doctor_agents.py": 74,
    "tests/test_grade_one_reader_per_format.py": 71,
    "tests/test_anchored_window_matching.py": 66,
    "tests/test_pi202_reads_every_length.py": 66,
    "tests/test_scan_jobs.py": 65,
    "tests/test_grade_an_order_to_run_a_script_is_read_however_it_is_written.py": 64,
    "tests/test_grade_the_follower_reads_a_command_as_text.py": 63,
    "tests/test_repo_ladder_corpus.py": 61,
}


# Files whose tests are dealt out one by one instead of being given to one part.
SPLIT_BY_TEST = frozenset({"tests/test_negation_cues_and_lists.py"})


def parse(spec):
    """'i/n' -> (i, n). Anything else is an error: a typo must not run the whole suite."""
    try:
        i, n = (int(x) for x in spec.split("/"))
    except ValueError:
        raise ValueError(f"CI_SHARD must look like 1/2, got {spec!r}")
    if not (n >= 1 and 1 <= i <= n):
        raise ValueError(f"CI_SHARD {spec!r}: need 1 <= i <= n")
    return i, n


def assign(paths, n):
    """{path: part number 1..n} for the file-granular files, deterministic in
    the set of paths. Files in SPLIT_BY_TEST are left out: they have no one part."""
    load = [0] * n
    out = {}
    for p in sorted(set(paths) - SPLIT_BY_TEST, key=lambda p: (-COST.get(p, DEFAULT_COST), p)):
        k = min(range(n), key=lambda j: (load[j], j))
        out[p] = k + 1
        load[k] += COST.get(p, DEFAULT_COST)
    return out


def path_of(nodeid):
    return nodeid.split("::", 1)[0]


def select(items, spec):
    """(kept, dropped) for part spec over a list of collected items."""
    i, n = parse(spec)
    part = assign([path_of(it.nodeid) for it in items], n)
    kept, dropped = [], []
    for it in items:
        p = path_of(it.nodeid)
        if p in SPLIT_BY_TEST:
            mine = zlib.crc32(it.nodeid.encode()) % n + 1 == i
        else:
            mine = part[p] == i
        (kept if mine else dropped).append(it)
    return kept, dropped


def spec_from_env():
    return os.environ.get("CI_SHARD", "").strip()
