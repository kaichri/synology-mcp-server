"""WP8-01 to WP8-04 release-blocker regressions over the in-process MCP string contract.

Synthetic provider responses only (Remote MCP callable mock, httpx.MockTransport for
Direct). A and B are the golden URLs; the Remote search step returns both for the
batch pipeline and the single tool fetches A.
"""

import asyncio
import json

import pytest

from test_web_v032_goldens import (
    A, B, PAGE, SECOND, QUERY, TEXT_PAGE, capture, combined, fetch, remote_fetch,
    remote_pipeline, search,
)

BOTH = json.dumps({"results": [PAGE, SECOND]})


def run_case(case, monkeypatch):
    return asyncio.run(capture(case, monkeypatch))


def fetch_payload(response, monkeypatch):
    return run_case(fetch(remote=remote_fetch(response), mode="remote_mcp"), monkeypatch)["text"]


def batch_pages(response, monkeypatch):
    result = run_case(combined(remote=remote_pipeline(response, BOTH), mode="remote_mcp"), monkeypatch)
    assert result["calls"][-1] == {"remote": "web_fetch_exa", "urls": [A, B]}
    pages = json.loads(result["text"])["contents"]["results"]
    assert [p["requested_url"] for p in pages] == [A, B]
    return pages


def single_pipeline_page(response, monkeypatch):
    case = combined(remote=remote_pipeline(response), mode="remote_mcp")
    [page] = json.loads(run_case(case, monkeypatch)["text"])["contents"]["results"]
    assert page["requested_url"] == A
    return page


def assert_fetch_error(text, reason=None):
    payload = json.loads(text)
    assert list(payload) == ["error"]
    assert payload["error"]["code"] == "EXA_UNAVAILABLE"
    if reason:
        assert payload["error"]["reason"] == reason


def assert_page_error(page, reason=None):
    assert page["text"] == ""
    assert page["error"]["code"] == "EXA_UNAVAILABLE"
    if reason:
        assert page["error"]["reason"] == reason


# ---------------------------------------------------------------- WP8-01

CONFLICT = {"url": B, "id": A, "title": "Pegel Nord", "text": "second"}


def test_wp8_01_conflicting_identity_is_not_a_single_fetch_success(monkeypatch):
    text = fetch_payload(json.dumps({"results": [CONFLICT]}), monkeypatch)
    assert "second" not in text
    assert_fetch_error(text)
    assert_page_error(single_pipeline_page(json.dumps({"results": [CONFLICT]}), monkeypatch))


def test_wp8_01_one_entry_never_serves_two_requested_urls(monkeypatch):
    pages = batch_pages(json.dumps({"results": [CONFLICT]}), monkeypatch)
    assert all("second" not in p["text"] for p in pages)
    for page in pages:
        assert_page_error(page)


def test_wp8_01_contradicting_claim_blocks_both_named_urls(monkeypatch):
    # A is named by PAGE (url) and by the conflicting entry (id): ambiguous in both directions.
    pages = batch_pages(json.dumps({"results": [PAGE, CONFLICT]}), monkeypatch)
    for page in pages:
        assert_page_error(page)


def test_wp8_01_id_is_a_fallback_only_without_url(monkeypatch):
    response = json.dumps({"results": [{"id": A, "title": "Pegel Süd", "text": "Nur ID."}]})
    assert "Nur ID." in fetch_payload(response, monkeypatch)
    response = json.dumps({"results": [{"id": B, "text": "Zweiter."}, {**PAGE, "id": A}]})
    first, second = batch_pages(response, monkeypatch)
    assert first["text"] == PAGE["text"] and "error" not in first
    assert second["text"] == "Zweiter." and second["url"] == B and "error" not in second


# ---------------------------------------------------------------- WP8-02

@pytest.mark.parametrize("response, reason", [
    ('{"results":[]}\n{"results":[]}', "empty_remote_result"),
    ('{"results":[', "malformed_remote_result"),
    ('{"results":[]}\n{"results":', "malformed_remote_result"),
])
def test_wp8_02_structured_fragments_are_never_page_text(response, reason, monkeypatch):
    assert_fetch_error(fetch_payload(response, monkeypatch), reason)
    assert_page_error(single_pipeline_page(response, monkeypatch), reason)


def test_wp8_02_standalone_source_line_is_not_free_text(monkeypatch):
    response = f"URL: {B}\nZweiter Seiteninhalt.\n"
    text = fetch_payload(response, monkeypatch)
    assert "Zweiter Seiteninhalt" not in text
    assert_fetch_error(text)
    assert_page_error(single_pipeline_page(response, monkeypatch))


def test_wp8_02_repeated_source_line_inside_an_entry_is_rejected(monkeypatch):
    response = f"# Pegel Süd\nURL: {A}\n\nErster Teil.\nURL: {B}\nFremder Teil.\n"
    pages = batch_pages(response, monkeypatch)
    for page in pages:
        assert_page_error(page)


def test_wp8_02_plain_text_and_markdown_stay_page_content(monkeypatch):
    assert fetch_payload(TEXT_PAGE, monkeypatch) == TEXT_PAGE
    markdown = "[Start](https://river.example/)\n\n{Hinweis} Synthetischer Text.\n"
    assert fetch_payload(markdown, monkeypatch) == markdown
    assert single_pipeline_page(markdown, monkeypatch)["text"] == markdown


def test_wp8_02_concatenated_valid_envelopes_keep_attributable_pages(monkeypatch):
    response = json.dumps({"results": [PAGE]}) + "\n" + json.dumps({"results": [SECOND]})
    first, second = batch_pages(response, monkeypatch)
    assert (first["text"], second["text"]) == (PAGE["text"], SECOND["text"])
    assert "error" not in first and "error" not in second


# ---------------------------------------------------------------- WP8-03

@pytest.mark.parametrize("entry", [
    {"url": A, "error": "failed"},
    {"url": A, "status": "error", "text": "Fehlerseite"},
    {"url": A},
    {"url": A, "text": "   ", "highlights": [None, ""]},
])
def test_wp8_03_error_and_empty_rows_are_failures(entry, monkeypatch):
    response = json.dumps({"results": [entry]})
    text = fetch_payload(response, monkeypatch)
    assert "failed" not in text and "Fehlerseite" not in text
    assert_fetch_error(text)
    assert_page_error(single_pipeline_page(response, monkeypatch))


def test_wp8_03_discarded_elements_never_reach_the_single_answer(monkeypatch):
    text = fetch_payload(json.dumps({"results": [PAGE, "unmapped"]}), monkeypatch)
    assert "unmapped" not in text
    assert PAGE["text"] in text and A in text


def test_wp8_03_failed_neighbour_keeps_successful_batch_entry(monkeypatch):
    first, second = batch_pages(json.dumps({"results": [PAGE, {"url": B, "error": "failed"}]}), monkeypatch)
    assert first["text"] == PAGE["text"] and "error" not in first
    assert_page_error(second)


def test_wp8_03_highlights_are_usable_content(monkeypatch):
    response = json.dumps({"results": [{"url": A, "highlights": ["Auszug."]}]})
    assert "Auszug." in fetch_payload(response, monkeypatch)


# ---------------------------------------------------------------- WP8-04

FRESH = {"structured": True, "freshness": "day"}


@pytest.mark.parametrize("arguments, mode", [(FRESH, "auto"), ({"structured": True}, "direct"), ({}, "direct")])
@pytest.mark.parametrize("body", [{"results": [None]}, {"results": [{}, "x", 3]}, {"results": [{"title": "T"}]}])
def test_wp8_04_unusable_direct_list_is_malformed_not_empty(arguments, mode, body, monkeypatch):
    # Auto with filters must not fall back (no Remote mock is registered).
    result = run_case(search(arguments, direct={"/search": body}, mode=mode), monkeypatch)
    payload = json.loads(result["text"])
    assert payload["error"]["code"] == "EXA_UNAVAILABLE"
    assert payload["error"]["reason"] == "malformed_response"
    assert [c.get("direct") for c in result["calls"]] == ["/search"]


def test_wp8_04_genuine_empty_list_stays_empty(monkeypatch):
    result = run_case(search(FRESH, direct={"/search": {"results": []}}), monkeypatch)
    payload = json.loads(result["text"])
    assert payload["results"] == [] and "error" not in payload


def test_wp8_04_mixed_list_reports_dropped_rows_without_inventing_results(monkeypatch):
    result = run_case(search({"structured": True}, direct={"/search": {"results": [None, PAGE]}}, mode="direct"),
                      monkeypatch)
    payload = json.loads(result["text"])
    assert [r["url"] for r in payload["results"]] == [A]
    assert payload["result_validation"] == {"received": 2, "returned": 1, "dropped": {"malformed_result": 1}}


def test_wp8_04_filter_rejections_keep_search_filter_unverifiable(monkeypatch):
    foreign = {**PAGE, "url": "https://other.example/x"}
    result = run_case(search({"structured": True, "domain_filter": ["river.example"]},
                             direct={"/search": {"results": [None, foreign]}}), monkeypatch)
    error = json.loads(result["text"])["error"]
    assert error["code"] == "SEARCH_FILTER_UNVERIFIABLE"
    assert error["attempts"][0]["dropped"] == {"domain_mismatch": 1}


def test_wp8_04_unfiltered_auto_uses_the_existing_unavailable_fallback(monkeypatch):
    case = search({"structured": True}, direct={"/search": {"results": [None]}},
                  remote={"web_search_exa": f"Title: Pegel Süd\nURL: {A}\nZusammenfassung.\n"})
    payload = json.loads(run_case(case, monkeypatch)["text"])
    assert payload["provider"] == "exa_remote_mcp"
    assert payload["fallbacks"][0]["code"] == "EXA_UNAVAILABLE"
    assert payload["fallbacks"][0]["reason"] == "malformed_response"
    assert QUERY  # The golden query is reused unchanged.
