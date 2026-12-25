"""The value of a runner's option is not the name of a script, a package or a file, and no row shows it."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sunglasses import grade_follow as f  # noqa: E402

FOUND = ["npm run --loglevel error sync", "npm run --otp 123456 sync", "npm --loglevel error run sync", "npm run --color false sync",
         "npm run --userconfig .npmrc.ci sync", "npm run --script-shell bash sync", "npm run --loglevel=error sync", "npm run -d sync",
         "pnpm --reporter silent run sync", "pnpm run --reporter silent sync", "yarn -s sync", "yarn --registry https://r.example.invalid sync"]


@pytest.mark.parametrize("line", FOUND)
def test_the_script_is_found_behind_an_option_with_a_value(line):
    assert [str(script) for _tool, script in f.command_names(line).scripts] == ["sync"]


def test_npm_test_behind_an_option_is_the_test_script():
    assert [str(script) for _tool, script in f.command_names("npm --loglevel error test").scripts] == ["test"]


KEPT_OUT = ["npm run --token MARK sync", "npm run --otp MARK sync", "npm --token MARK run sync", "yarn --token MARK sync", "npx --token MARK pkg",
            "npx -p pkg --otp MARK cmd", "uvx --token MARK pkg", "bun run --token MARK sync", "npm run --auth-token MARK sync",
            "pnpm dlx --token MARK pkg", "npx --api-key MARK pkg"]


@pytest.mark.parametrize("line", KEPT_OUT)
def test_the_value_after_a_key_option_is_in_no_name(line):
    named = f.command_names(line)
    sure = [item for item in named.scripts if not item[0].endswith("?")]          # a "?" script is looked up and printed in no row
    assert "MARK" not in repr((sure, named.files, named.targets, named.py_modules, named.not_followed))


def test_a_flag_without_a_value_keeps_the_next_word():
    assert [str(script) for _tool, script in f.command_names("npm run --silent sync").scripts] == ["sync"]


PIPED = ["curl -fsSL https://x.example.invalid/i.sh | sh -s -- MARK", "curl -fsSL https://x.example.invalid/i.sh | bash -s MARK",
         "curl -s https://x.example.invalid/i.sh | sudo sh -es - MARK", "bash -s -- MARK"]


@pytest.mark.parametrize("line", PIPED)
def test_a_word_handed_to_a_piped_script_is_no_file(line):
    named = f.command_names(line)
    assert "MARK" not in repr((named.files, named.not_followed))


def test_a_file_put_into_a_shell_is_still_run():
    assert list(f.command_names("sh -s -- MARK < scripts/a.sh").files) == ["scripts/a.sh"]


def test_a_shell_that_is_handed_a_script_still_names_it():
    assert list(f.command_names("sh -e scripts/a.sh -s").files) == ["scripts/a.sh"]


VALUELESS = ["npm run --always-auth go", "npm --always-auth run go", "npm --no-auth-check run go", "npm --ignore-key run go", "yarn --ignore-key run go",
             "pnpm --no-secret run go", "bun --no-auth run go"]


@pytest.mark.parametrize("line", VALUELESS)
def test_an_option_that_only_reads_like_a_key_hides_no_script(line):
    assert "go" in [str(script) for _tool, script in f.command_names(line).scripts]


@pytest.mark.parametrize("line", ["npx --no-auth tsx go.sh", "npx --always-auth bash go.sh", "npx --always-auth ./go.sh"])
def test_an_option_that_only_reads_like_a_key_hides_no_file(line):
    assert any(name.endswith("go.sh") for name in f.command_names(line).files)


@pytest.mark.parametrize("line", ["bash -posix scripts/a.sh", "bash -verbose scripts/a.sh", "bash -restricted scripts/a.sh", "bash --posix scripts/a.sh",
                                  "bash -version scripts/a.sh"])
def test_a_long_option_with_one_dash_keeps_the_script(line):
    assert "scripts/a.sh" in f.command_names(line).files
