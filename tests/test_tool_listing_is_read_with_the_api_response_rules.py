"""A tools/list page is read with the rules declared for api_response, and a tool result with those and the rules declared for tool_output.

The engine answers a scan on api_response with its own rules and the rules declared for tool_output. The proxy
scans two kinds of content on that channel. A tool result is read as the engine answers it. A tools/list page is
read with the rules declared for api_response. Each row builds an engine whose one rule is declared for
tool_output alone, so what ran is read off the answer: the rule's finding is present or it is not.
"""
import pytest

from sunglasses.engine import SunglassesEngine
from sunglasses.proxy import inspection, route, selector

PHRASE = "marker phrase for the tool output door"


def _engine(channel):
    rule = {"id": "GLS-TEST-001", "name": "a test rule", "category": "prompt_injection", "severity": "high",
            "channel": channel, "keywords": [PHRASE], "description": "a test rule", "regex": [PHRASE]}
    return SunglassesEngine(patterns=[rule])


def _page(text):
    return {"tools": [{"name": "t", "description": text, "inputSchema": {"type": "object", "properties": {}}}]}


def _listing_answer(monkeypatch, engine, text):
    monkeypatch.setattr(inspection, "_engine", engine)
    r = route.Route(session=None, log=None, upstream_write=None, client_write=None, catalog={"GLS-TEST-001"})
    return r._scan_page(_page(text))


def _result_answer(monkeypatch, engine, text):
    monkeypatch.setattr(inspection, "_engine", engine)
    page = _page(text)
    binding = {"digest": "d" * 64, "channel": selector.API_RESPONSE, "generation": 1, "invocation_token": "tok"}
    held = selector.content_bytes(page)
    return inspection.scan(page, channel=selector.API_RESPONSE, binding=binding, content_bytes=held)


def test_a_tool_result_is_read_with_the_rules_declared_for_tool_output(monkeypatch):
    answer = _result_answer(monkeypatch, _engine(["tool_output"]), PHRASE)
    assert answer["decision"] == "block" and len(answer["findings"]) == 1


def test_a_tool_listing_is_read_with_the_rules_declared_for_api_response(monkeypatch):
    answer = _listing_answer(monkeypatch, _engine(["tool_output"]), PHRASE)
    assert answer["decision"] == "allow" and answer["findings"] == []


def test_a_tool_listing_is_read_with_the_rules_declared_for_api_response_and_stops_on_one(monkeypatch):
    answer = _listing_answer(monkeypatch, _engine(["api_response"]), PHRASE)
    assert answer["decision"] == "block" and len(answer["findings"]) == 1


def test_the_engine_answer_on_api_response_reads_the_tool_output_rules(monkeypatch):
    assert _engine(["tool_output"]).scan(PHRASE, channel="api_response").decision == "block"


def test_a_tool_result_after_a_listing_is_read_with_the_tool_output_rules(monkeypatch):
    engine = _engine(["tool_output"])
    assert _listing_answer(monkeypatch, engine, PHRASE)["decision"] == "allow"
    assert _result_answer(monkeypatch, engine, PHRASE)["decision"] == "block"


def test_a_listing_scan_that_raises_leaves_the_reading_of_a_tool_result(monkeypatch):
    engine = _engine(["tool_output"])
    monkeypatch.setattr(inspection, "_engine", engine)
    r = route.Route(session=None, log=None, upstream_write=None, client_write=None,
                    scan=lambda *a, **k: (_ for _ in ()).throw(RuntimeError("scan")))
    with pytest.raises(RuntimeError):
        r._scan_page(_page(PHRASE))
    assert _result_answer(monkeypatch, engine, PHRASE)["decision"] == "block"


def _our_listing():
    from sunglasses import mcp
    return mcp.handle_tools_list({})


def _call(scan, page, listing):
    binding = {"digest": "d" * 64, "channel": selector.API_RESPONSE, "generation": 1, "invocation_token": "tok"}
    held = selector.content_bytes(page)
    if not listing:
        return scan(page, channel=selector.API_RESPONSE, binding=binding, content_bytes=held)
    with inspection.reading_a_tool_listing():
        return scan(page, channel=selector.API_RESPONSE, binding=binding, content_bytes=held)


def _same(a, b):
    return (a["decision"], sorted(f["rule_id"] for f in a["findings"])) == (b["decision"], sorted(f["rule_id"] for f in b["findings"]))


@pytest.fixture
def process_scan():
    from sunglasses.proxy import worker_process
    scan = worker_process.ProcessScan()
    yield scan
    scan.close()


def test_a_listing_through_the_process_worker_is_read_as_the_in_process_scan_reads_it(process_scan):
    page = _our_listing()
    answer = _call(process_scan, page, listing=True)
    assert _same(answer, _call(inspection.scan, page, listing=True)) and answer["decision"] == "allow"


def test_a_tool_result_through_the_process_worker_is_read_as_the_in_process_scan_reads_it(process_scan):
    page = _our_listing()
    assert _same(_call(process_scan, page, listing=False), _call(inspection.scan, page, listing=False))


def test_a_tool_result_right_after_a_listing_on_one_process_worker_is_read_as_a_tool_result(process_scan):
    page = _our_listing()
    assert _call(process_scan, page, listing=True)["decision"] == "allow"
    assert _same(_call(process_scan, page, listing=False), _call(inspection.scan, page, listing=False))
