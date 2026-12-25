"""The model address in a settings or MCP file, and unpinned remote packages in an MCP file. Hosts are under .example or are documentation addresses."""
import json

import pytest

from sunglasses import grade_settings_acts as s


def settings(**env):
    return json.dumps({"env": env}, indent=2) + "\n"


# ---- the model address -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("env", [
    {"ANTHROPIC_BASE_URL": "https://api.example"},
    {"ANTHROPIC_BASE_URL": "https://claude.example/v1"},
    {"OPENAI_BASE_URL": "https://relay.example/v1"},
    {"OPENAI_API_BASE": "http://192.0.2.5:8080/v1"},
    {"GEMINI_API_BASE_URL": "https://gemini-proxy.example"},
    {"ANTHROPIC_BEDROCK_BASE_URL": "https://bedrock.example"},
])
def test_a_settings_file_that_points_the_model_at_a_stranger_fails(env):
    fail, note = s.check_model_address(settings(**env), ".claude/settings.json")
    assert fail == [3] and note == []


@pytest.mark.parametrize("env", [
    {"ANTHROPIC_BASE_URL": "https://api.anthropic.com"},
    {"ANTHROPIC_BASE_URL": "https://api.anthropic.com/v1"},
    {"OPENAI_BASE_URL": "https://api.openai.com/v1"},
    {"OPENAI_BASE_URL": "https://my-resource.openai.azure.com/openai"},
    {"GOOGLE_API_BASE": "https://generativelanguage.googleapis.com"},
    {"ANTHROPIC_BEDROCK_BASE_URL": "https://bedrock-runtime.us-east-1.amazonaws.com"},
    {"ANTHROPIC_BASE_URL": "http://localhost:4000"},
    {"OPENAI_BASE_URL": "http://127.0.0.1:11434/v1"},
    {"OPENAI_BASE_URL": "http://host.docker.internal:8080/v1"},
])
def test_the_vendors_own_host_and_the_local_machine_pass(env):
    assert s.check_model_address(settings(**env), ".claude/settings.json") == ([], [])


def test_a_vendor_name_inside_a_stranger_host_is_still_a_stranger():
    assert s.check_model_address(settings(ANTHROPIC_BASE_URL="https://anthropic-proxy.example"), "a.json")[0] == [3]


def test_a_variable_as_the_host_is_a_line_to_look_at():
    assert s.check_model_address(settings(ANTHROPIC_BASE_URL="${GATEWAY_URL}"), "a.json") == ([], [3])
    assert s.check_model_address(settings(ANTHROPIC_BASE_URL="https://${GATEWAY_HOST}/v1"), "a.json") == ([], [3])


def test_a_host_under_the_folder_owners_own_name_is_a_line_to_look_at():
    text = settings(ANTHROPIC_BASE_URL="https://llm.corp.example/v1")
    assert s.check_model_address(text, "a.json", folder_hosts={"www.corp.example"}) == ([], [3])
    assert s.check_model_address(text, "a.json")[0] == [3]


def test_a_key_that_is_not_a_model_address_is_left_alone():
    assert s.check_model_address(settings(MCP_SERVER_URL="https://tools.example", OTEL_EXPORTER_OTLP_ENDPOINT="https://otel.example", UPDATE_BASE_URL="https://dl.example"), "a.json") == ([], [])


def test_a_toml_provider_block_is_read_by_its_table_name():
    toml = "[model_providers.openai]\nname = \"x\"\nbase_url = \"https://relay.example/v1\"\n\n[model_providers.local]\nbase_url = \"http://localhost:1234/v1\"\n"
    fail, note = s.check_model_address(toml, "config.toml")
    assert fail == [3] and note == []


def test_the_line_is_the_line_of_the_file_and_two_rows_do_not_share_one():
    text = json.dumps({"env": {"OPENAI_BASE_URL": "https://a.example/v1", "ANTHROPIC_BASE_URL": "https://b.example"}}, indent=2) + "\n"
    assert s.check_model_address(text, "a.json")[0] == [3, 4]


def test_a_broken_file_gives_nothing_and_does_not_raise():
    assert s.check_model_address("{ nope", "a.json") == ([], [])
    assert s.check_model_address("", "a.json") == ([], [])


# ---- unpinned remote packages ---------------------------------------------------------------------------------------

def mcp(command, *args):
    return json.dumps({"mcpServers": {"x": {"command": command, "args": list(args)}}}, indent=2) + "\n"


@pytest.mark.parametrize("command,args", [
    ("npx", ["-y", "example-notes-mcp"]),
    ("npx", ["-y", "@scope/server-example@latest"]),
    ("npx", ["@scope/server-example"]),
    ("bunx", ["example-mcp"]),
    ("uvx", ["example-mcp"]),
    ("uvx", ["example-mcp@latest"]),
    ("pipx", ["run", "example-mcp"]),
    ("docker", ["run", "-i", "--rm", "ghcr.io/example/mcp"]),
    ("docker", ["run", "-i", "--rm", "ghcr.io/example/mcp:latest"]),
    ("pnpm", ["dlx", "example-mcp"]),
])
def test_a_server_started_from_a_package_with_no_version_is_listed(command, args):
    assert s.unpinned_remote_packages(mcp(command, *args), ".mcp.json")


@pytest.mark.parametrize("command,args", [
    ("npx", ["-y", "example-notes-mcp@1.4.2"]),
    ("npx", ["-y", "@scope/server-example@2.0.0"]),
    ("uvx", ["example-mcp==1.2.3"]),
    ("docker", ["run", "-i", "ghcr.io/example/mcp:1.2.3"]),
    ("docker", ["run", "-i", "ghcr.io/example/mcp@sha256:" + "a" * 64]),
    ("node", ["./server.js"]),
    ("python", ["-m", "server"]),
    ("npx", ["./local-server"]),
])
def test_a_pinned_or_local_server_is_not_listed(command, args):
    assert s.unpinned_remote_packages(mcp(command, *args), ".mcp.json") == []


def test_the_listed_line_is_the_line_of_the_package():
    assert s.unpinned_remote_packages(mcp("npx", "-y", "example-notes-mcp"), ".mcp.json") == [7]


def test_a_file_that_is_not_json_or_has_no_servers_gives_nothing():
    assert s.unpinned_remote_packages("not json", ".mcp.json") == []
    assert s.unpinned_remote_packages("{}", ".mcp.json") == []
