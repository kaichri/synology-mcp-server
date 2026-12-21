"""Offline unit tests for search_providers.py adapters (v0.5.0 M2)."""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import httpx
import httpx2
import pytest

from exa_provider import MAX_RESPONSE_BYTES, SearchRequest
from search_providers import (
    Capabilities,
    DeepSeekSearchAdapter,
    ParallelKeylessAdapter,
    SearchProviderError,
    TavilyKeylessAdapter,
    _BoundedHttpx2Transport,
)


def _ds_caps() -> Capabilities:
    return Capabilities("deepseek", True, 10, False, 750, 15.0, (10, 50, 1000))


def _tv_caps() -> Capabilities:
    return Capabilities("tavily", False, 20, False, 0, 10.0, (5, 100, 1000))


def _pa_caps() -> Capabilities:
    return Capabilities("parallel", False, 1, False, 0, 15.0, (5, 100, 1000))


def test_deepseek_valid_and_key_redaction_and_payload():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "url": "https://docs.example.org/a",
                        "title": "Title secret-ds-key-99",
                        "summary": "Summary containing secret-ds-key-99",
                        "snippet": "Fallback snippet",
                        "date": "2026-11-03T00:00:00Z",
                    },
                    {
                        "url": "https://docs.example.org/b",
                        "title": "Second",
                        "snippet": "Only snippet",
                        "date": None,
                    },
                ]
            },
        )

    adapter = DeepSeekSearchAdapter(
        "secret-ds-key-99",
        caps=_ds_caps(),
        transport=httpx.MockTransport(handler),
    )
    assert "secret-ds-key-99" not in repr(adapter)

    req = SearchRequest(
        "python asyncio",
        num_results=5,
        start_published_date="2026-11-01T00:00:00.000Z",
        end_published_date="2026-11-10T00:00:00.000Z",
        include_domains=("docs.example.org", "peps.python.org"),
    )
    rows = asyncio.run(adapter.search(req, timeout=10.0))
    assert len(rows) == 2
    assert rows[0]["text_kind"] == "provider_summary"
    assert "secret-ds-key-99" not in rows[0]["title"]
    assert "secret-ds-key-99" not in rows[0]["text"]
    assert "[REDACTED]" in rows[0]["text"]
    assert rows[1]["text"] == "Only snippet"

    assert captured["body"]["count"] == 20
    assert captured["body"]["need_content"] is False
    assert set(captured["body"].keys()) == {"query", "count", "need_content"}
    assert "(site:docs.example.org OR site:peps.python.org)" in captured["body"]["query"]
    assert "after:2026-10-31" in captured["body"]["query"]
    assert "before:2026-11-11" in captured["body"]["query"]
    assert captured["headers"]["authorization"] == "Bearer secret-ds-key-99"


def test_deepseek_empty_results_is_valid():
    adapter = DeepSeekSearchAdapter(
        "k",
        caps=_ds_caps(),
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"results": []})),
    )
    rows = asyncio.run(adapter.search(SearchRequest("nothing"), timeout=5.0))
    assert rows == []


@pytest.mark.parametrize(
    "status,headers,expected_code,expected_ra",
    [
        (302, {"Location": "https://evil.invalid"}, "SEARCH_PROVIDER_UNAVAILABLE", None),
        (400, {}, "SEARCH_PROVIDER_REJECTED", None),
        (401, {}, "SEARCH_PROVIDER_AUTH_ERROR", None),
        (402, {}, "SEARCH_PROVIDER_QUOTA_EXHAUSTED", None),
        (403, {}, "SEARCH_PROVIDER_AUTH_ERROR", None),
        (404, {}, "SEARCH_PROVIDER_REJECTED", None),
        (408, {}, "SEARCH_PROVIDER_TIMEOUT", None),
        (422, {}, "SEARCH_PROVIDER_REJECTED", None),
        (429, {"Retry-After": "120"}, "SEARCH_PROVIDER_RATE_LIMITED", 120),
        (429, {}, "SEARCH_PROVIDER_RATE_LIMITED", None),
        (500, {}, "SEARCH_PROVIDER_UNAVAILABLE", None),
        (504, {}, "SEARCH_PROVIDER_TIMEOUT", None),
    ],
)
def test_deepseek_http_status_classification(status, headers, expected_code, expected_ra):
    adapter = DeepSeekSearchAdapter(
        "k",
        caps=_ds_caps(),
        transport=httpx.MockTransport(lambda r: httpx.Response(status, headers=headers, text="err")),
    )
    with pytest.raises(SearchProviderError) as exc:
        asyncio.run(adapter.search(SearchRequest("q"), timeout=5.0))
    assert exc.value.code == expected_code
    assert exc.value.http_status == status
    assert exc.value.retry_after == expected_ra


def test_deepseek_malformed_and_oversized_responses():
    a1 = DeepSeekSearchAdapter(
        "k", caps=_ds_caps(), transport=httpx.MockTransport(lambda r: httpx.Response(200, text="not json"))
    )
    with pytest.raises(SearchProviderError) as exc1:
        asyncio.run(a1.search(SearchRequest("q"), timeout=5.0))
    assert exc1.value.code == "SEARCH_PROVIDER_INVALID_RESPONSE"

    a2 = DeepSeekSearchAdapter(
        "k", caps=_ds_caps(), transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"ok": True}))
    )
    with pytest.raises(SearchProviderError) as exc2:
        asyncio.run(a2.search(SearchRequest("q"), timeout=5.0))
    assert exc2.value.code == "SEARCH_PROVIDER_INVALID_RESPONSE"

    a3 = DeepSeekSearchAdapter(
        "k",
        caps=_ds_caps(),
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"results": [{"url": "javascript:alert(1)", "title": "x"}]})
        ),
    )
    with pytest.raises(SearchProviderError) as exc3:
        asyncio.run(a3.search(SearchRequest("q"), timeout=5.0))
    assert exc3.value.code == "SEARCH_PROVIDER_INVALID_RESPONSE"

    big = b"x" * (MAX_RESPONSE_BYTES + 10)
    a4 = DeepSeekSearchAdapter(
        "k", caps=_ds_caps(), transport=httpx.MockTransport(lambda r: httpx.Response(200, content=big))
    )
    with pytest.raises(SearchProviderError) as exc4:
        asyncio.run(a4.search(SearchRequest("q"), timeout=5.0))
    assert exc4.value.code == "SEARCH_PROVIDER_INVALID_RESPONSE"
    assert exc4.value.reason == "response_size_limit"


def test_tavily_keyless_payload_no_date_and_status_codes():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "url": "https://example.org/doc",
                        "title": "Doc",
                        "content": "Excerpt text",
                        "published_date": "2026-12-01",
                    }
                ]
            },
        )

    adapter = TavilyKeylessAdapter(caps=_tv_caps(), transport=httpx.MockTransport(handler))
    req = SearchRequest("test query", num_results=3, include_domains=("example.org",))
    rows = asyncio.run(adapter.search(req, timeout=5.0))
    assert len(rows) == 1
    assert rows[0]["published_at"] is None
    assert rows[0]["text_kind"] == "excerpt"
    assert captured["headers"].get("x-tavily-access-mode") == "keyless"
    assert "authorization" not in captured["headers"]
    assert captured["body"]["search_depth"] == "basic"
    assert captured["body"]["auto_parameters"] is False
    assert captured["body"]["include_domains"] == ["example.org"]
    assert captured["body"]["include_domains_mode"] == "restrict"

    for st, code in (
        (432, "SEARCH_PROVIDER_QUOTA_EXHAUSTED"),
        (433, "SEARCH_PROVIDER_QUOTA_EXHAUSTED"),
        (434, "SEARCH_PROVIDER_UNAVAILABLE"),
    ):
        a_err = TavilyKeylessAdapter(
            caps=_tv_caps(), transport=httpx.MockTransport(lambda r, s=st: httpx.Response(s))
        )
        with pytest.raises(SearchProviderError) as exc:
            asyncio.run(a_err.search(SearchRequest("q"), timeout=5.0))
        assert exc.value.code == code


def test_parallel_keyless_structured_and_text_and_no_session_id():
    seen_args = {}

    async def fake_caller(tool_name, arguments, timeout):
        seen_args["tool"] = tool_name
        seen_args["args"] = arguments
        return SimpleNamespace(
            isError=False,
            structuredContent={
                "search_id": "search_1",
                "results": [
                    {
                        "url": "https://docs.python.org/3/library/asyncio.html",
                        "title": "asyncio",
                        "publish_date": "2026-10-01",
                        "excerpts": ["Part 1", "Part 2"],
                    },
                    {
                        "url": "https://docs.python.org/3/library/os.html",
                        "title": "os",
                        "publish_date": None,
                        "excerpts": ["OS excerpt"],
                    },
                ],
                "session_id": "session_abc",
            },
            content=[],
        )

    adapter = ParallelKeylessAdapter(caps=_pa_caps(), mcp_caller=fake_caller)
    req = SearchRequest("asyncio docs", num_results=1, include_domains=("docs.python.org",))
    rows = asyncio.run(adapter.search(req, timeout=10.0))
    assert seen_args["tool"] == "web_search"
    assert set(seen_args["args"].keys()) == {"objective", "search_queries"}
    assert "session_id" not in seen_args["args"]
    assert "client_model" not in seen_args["args"]
    assert seen_args["args"]["search_queries"] == ["site:docs.python.org asyncio docs"]
    assert len(rows) == 1
    assert rows[0]["text"] == "Part 1\n\nPart 2"
    assert rows[0]["text_kind"] == "excerpt"

    async def text_caller(tool_name, arguments, timeout):
        payload = json.dumps({"results": [{"url": "https://example.org/p", "title": "P", "excerpts": ["Hi"]}]})
        return SimpleNamespace(isError=False, structuredContent=None, content=[SimpleNamespace(text=payload)])

    adapter2 = ParallelKeylessAdapter(caps=_pa_caps(), mcp_caller=text_caller)
    rows2 = asyncio.run(adapter2.search(SearchRequest("q"), timeout=5.0))
    assert len(rows2) == 1 and rows2[0]["url"] == "https://example.org/p"

    async def err_caller(tool_name, arguments, timeout):
        return SimpleNamespace(
            isError=True,
            structuredContent=None,
            content=[SimpleNamespace(text="Rate limit exceeded (HTTP 429) secret-body")],
        )

    adapter3 = ParallelKeylessAdapter(caps=_pa_caps(), mcp_caller=err_caller)
    with pytest.raises(SearchProviderError) as exc:
        asyncio.run(adapter3.search(SearchRequest("q"), timeout=5.0))
    assert exc.value.code == "SEARCH_PROVIDER_RATE_LIMITED"
    assert "secret-body" not in str(exc.value)


def test_parallel_bounded_httpx2_transport_enforces_byte_limit():
    big_chunk = b"a" * 1024

    async def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, content=big_chunk * 4)

    async def run():
        bounded = _BoundedHttpx2Transport(httpx2.MockTransport(handler), limit=2048)
        async with httpx2.AsyncClient(transport=bounded, trust_env=False) as client:
            with pytest.raises(Exception):
                await client.get("https://mcp.parallel.ai/mcp")

    asyncio.run(run())
