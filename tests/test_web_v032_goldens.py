"""MCP string contracts captured from production source revision be12d2a."""

import asyncio
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import httpx
import pytest
from mcp import Client

import exa_provider
import server


FIXTURE = Path(__file__).parent / "fixtures" / "web-v0.3.2.json"
FROZEN = datetime.fromisoformat("2026-03-31T12:34:56+00:00")
QUERY = "Synthetische Wasserstandsmeldung"
A = "https://river.example/a"
B = "https://river.example/b"
FOREIGN = "https://other.example/unrelated"
PAGE = {"url": A, "title": "Pegel Süd", "text": "Synthetischer Messwert.", "publishedDate": "2026-03-29"}
SECOND = {"url": B, "title": "Pegel Nord", "text": "Zweiter Treffer."}
RESULTS = {"results": [PAGE], "requestId": "fixture-search", "costDollars": {"total": 0.001}}
EMPTY = {"results": []}
REMOTE_SEARCH = f"Title: Pegel Süd\nURL: {A}\nPublished: 2026-03-29\nZusammenfassung.\n"
TEXT_PAGE = "# Pegel Süd\n\nSynthetischer Seiteninhalt.\n"
DIRECT_FAILURE = (503, {"error": "fixture unavailable"})
REMOTE_FAILURE = TimeoutError("synthetic remote timeout")


@dataclass(frozen=True)
class Case:
    tool: str
    arguments: dict
    direct: dict = field(default_factory=dict)
    remote: dict = field(default_factory=dict)
    mode: str = "auto"


def search(arguments=None, **options):
    return Case("web_search", {"query": QUERY, **(arguments or {})}, **options)


def fetch(**options):
    return Case("web_fetch", {"url": A}, **options)


def combined(**options):
    return Case("web_search_and_fetch", {"query": QUERY, "num_results": 2, "fetch_top": 2}, **options)


def remote_fetch(response):
    return {"web_fetch_exa": response}


def remote_pipeline(response, search_response=REMOTE_SEARCH):
    return {"web_search_exa": search_response, **remote_fetch(response)}


STABLE = {
    "search_direct_text": search(direct={"/search": RESULTS}, mode="direct"),
    "search_direct_filtered_structured": search(
        {"structured": True, "freshness": "month", "domain_filter": ["*.river.example", "*.river.example"]},
        direct={"/search": RESULTS},
    ),
    "search_direct_date_range_structured": search(
        {"structured": True, "date_after": "2026-03-01", "date_before": "2026-03-31"},
        direct={"/search": RESULTS},
    ),
    "search_remote_text": search(remote={"web_search_exa": REMOTE_SEARCH}, mode="remote_mcp"),
    "search_fallback_structured": search(
        {"structured": True},
        direct={"/search": DIRECT_FAILURE}, remote={"web_search_exa": REMOTE_SEARCH},
    ),
    "search_filtered_failure": search(
        {"structured": True, "domain_filter": ["river.example"]}, direct={"/search": DIRECT_FAILURE},
    ),
    "search_empty": search(
        {"structured": True}, direct={"/search": EMPTY}, remote={"web_search_exa": REMOTE_SEARCH},
    ),
    "search_remote_empty": search(
        {"structured": True}, remote={"web_search_exa": json.dumps(EMPTY)}, mode="remote_mcp",
    ),
    "fetch_direct_text": fetch(direct={"/contents": RESULTS}, mode="direct"),
    "fetch_remote_text": fetch(remote=remote_fetch(TEXT_PAGE), mode="remote_mcp"),
    "fetch_fallback_text": fetch(direct={"/contents": DIRECT_FAILURE}, remote=remote_fetch(TEXT_PAGE)),
    "fetch_remote_failure": fetch(remote=remote_fetch(REMOTE_FAILURE), mode="remote_mcp"),
    "deep_direct_grounded": Case(
        "web_deep_search", {"query": QUERY},
        direct={"/search": {
            **RESULTS,
            "output": {"content": "Synthetische Synthese.", "grounding": [
                {"field": "content", "citations": [{"title": PAGE["title"], "url": A}]},
            ]},
        }},
    ),
    "deep_remote_refused": Case("web_deep_search", {"query": QUERY}, mode="remote_mcp"),
    "combined_direct_partial": combined(direct={
        "/search": {"results": [PAGE, SECOND]},
        "/contents": {
            "results": [PAGE],
            "statuses": [{"id": B, "status": "error", "error": {"tag": "CRAWL_NOT_FOUND"}}],
        },
    }),
    "combined_partial_fallback": combined(
        direct={
            "/search": {"results": [PAGE, SECOND]},
            "/contents": {
                "results": [PAGE],
                "statuses": [{"id": B, "status": "error", "error": {"tag": "CRAWL_TIMEOUT"}}],
            },
        },
        remote=remote_fetch(json.dumps({"results": [SECOND]})),
    ),
    "combined_remote_partial": combined(
        remote=remote_pipeline(json.dumps(RESULTS), json.dumps({"results": [PAGE, SECOND]})),
        mode="remote_mcp",
    ),
    "combined_remote_text": combined(remote=remote_pipeline(TEXT_PAGE), mode="remote_mcp"),
    "combined_empty": combined(direct={"/search": EMPTY}),
}

# Historical observations are provenance only. Desired behavior is asserted separately.
F3_RESPONSES = {
    "empty": json.dumps(EMPTY),
    "malformed_structure": json.dumps({"results": {"unexpected": True}}),
    "foreign_url": json.dumps({"results": [{**PAGE, "url": FOREIGN}]}),
}
F3 = {
    **{f"fetch_{name}": fetch(remote=remote_fetch(response), mode="remote_mcp")
       for name, response in F3_RESPONSES.items()},
    **{f"combined_{name}": combined(remote=remote_pipeline(response), mode="remote_mcp")
       for name, response in F3_RESPONSES.items()},
}


class FrozenDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        return FROZEN.astimezone(tz) if tz else FROZEN.replace(tzinfo=None)


async def capture(case, monkeypatch):
    calls = []

    def direct(request):
        path = request.url.path
        assert path in case.direct, f"Unexpected Direct request {path}"
        payload = json.loads(request.content)
        details = {key: payload[key] for key in
                   ("type", "urls", "startPublishedDate", "endPublishedDate", "includeDomains") if key in payload}
        calls.append({"direct": path, **details})
        response = case.direct[path]
        status, body = response if isinstance(response, tuple) else (200, response)
        return httpx.Response(status, json=body)

    async def remote(tool, arguments):
        assert tool in case.remote, f"Unexpected Remote request {tool}"
        calls.append({"remote": tool, **({"urls": arguments["urls"]} if "urls" in arguments else {})})
        response = case.remote[tool]
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(server, "datetime", FrozenDatetime)
    monkeypatch.setattr(exa_provider, "now", FROZEN.isoformat)
    monkeypatch.setattr(exa_provider, "shared_circuit", lambda _: exa_provider.CircuitBreaker(clock=lambda: 0))
    monkeypatch.setattr(server, "call_exa", remote)
    monkeypatch.setenv("EXA_PROVIDER", case.mode)
    monkeypatch.setenv("EXA_API_KEY", "synthetic-wp0-key")
    monkeypatch.delenv("EXA_QUOTA_COOLDOWN_SECONDS", raising=False)
    monkeypatch.delenv("EXA_RATE_LIMIT_COOLDOWN_SECONDS", raising=False)
    async with httpx.AsyncClient(transport=httpx.MockTransport(direct), trust_env=False) as http:
        monkeypatch.setattr(exa_provider, "_shared_http_client", lambda: http)
        async with Client(server.mcp) as client:
            response = await client.call_tool(case.tool, case.arguments)
    assert not response.is_error
    assert len(response.content) == 1
    assert response.content[0].type == "text"
    assert isinstance(response.content[0].text, str)
    return {"calls": calls, "text": response.content[0].text}


@pytest.mark.parametrize("name", STABLE)
def test_v032_mcp_string_matches_golden(name, monkeypatch):
    expected = json.loads(FIXTURE.read_text(encoding="utf-8"))["stable"][name]
    assert asyncio.run(capture(STABLE[name], monkeypatch)) == expected


F3_REASONS = {"empty": "empty_remote_result", "malformed_structure": "malformed_remote_result",
              "foreign_url": "unmapped_remote_result"}


@pytest.mark.parametrize("name", F3)
def test_f3_structured_fetch_requires_a_matching_url(name, monkeypatch):
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    result = asyncio.run(capture(F3[name], monkeypatch))
    assert result != fixture["f3_observed"][name]
    assert result == fixture["f3_fixed"][name]
    payload = json.loads(result["text"])
    if name.startswith("combined_"):
        [page] = payload["contents"]["results"]
        error = page["error"]
        assert page["requested_url"] == A
        assert page["text"] == ""
    else:
        assert list(payload) == ["error"]
        error = payload["error"]
    assert error["code"] == "EXA_UNAVAILABLE"
    assert error["reason"] == F3_REASONS[name.split("_", 1)[1]]


@pytest.mark.parametrize("response, reason", [
    (json.dumps(EMPTY), "empty_remote_result"),
    (json.dumps({"results": {"unexpected": True}}), "malformed_remote_result"),
])
def test_f3_failed_remote_batch_reports_every_requested_url(response, reason, monkeypatch):
    case = combined(remote=remote_pipeline(response, json.dumps({"results": [PAGE, SECOND]})), mode="remote_mcp")
    result = asyncio.run(capture(case, monkeypatch))
    assert result["calls"][-1] == {"remote": "web_fetch_exa", "urls": [A, B]}
    pages = json.loads(result["text"])["contents"]["results"]
    assert [p["requested_url"] for p in pages] == [A, B]
    assert all(p["text"] == "" and p["error"]["code"] == "EXA_UNAVAILABLE"
               and p["error"]["reason"] == reason for p in pages)
