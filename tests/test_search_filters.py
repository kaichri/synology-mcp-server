"""Validation and mapping tests for CK MCP web_search filters."""
import asyncio
from datetime import datetime, timezone
import json

import pytest

import server


def test_freshness_mapping_matches_openclaw_semantics():
    now = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    assert server._freshness_start_date("day", now) == "2026-12-16T10:00:00Z"
    assert server._freshness_start_date("week", now) == "2026-12-10T10:00:00Z"
    assert server._freshness_start_date("month", now) == "2026-11-17T10:00:00Z"
    assert server._freshness_start_date("year", now) == "2025-12-17T10:00:00Z"
    leap = datetime(2024, 2, 29, 10, 0, 0, tzinfo=timezone.utc)
    assert server._freshness_start_date("year", leap) == "2023-03-01T10:00:00Z"


def test_parse_filters_maps_and_preserves_supported_values():
    parsed = server._parse_search_filters(
        freshness="", date_after="2026-12-01", date_before="2026-12-17",
        domain_filter=["example.org/path", "*.example.com"],
    )
    assert parsed["start_published_date"] == "2026-12-01T00:00:00.000Z"
    assert parsed["end_published_date"] == "2026-12-17T00:00:00.000Z"
    assert parsed["include_domains"] == ("example.org/path", "*.example.com")
    assert parsed["echo"]["domain_filter"] == ["example.org/path", "*.example.com"]

    fresh = server._parse_search_filters(freshness="day")
    assert fresh["start_published_date"].endswith("Z")
    assert fresh["echo"]["freshness"] == "day"
    assert server._parse_search_filters()[ "echo"] is None


@pytest.mark.parametrize("kwargs,reason", [
    ({"freshness": "hour"}, "invalid_freshness"),
    ({"freshness": 0}, "invalid_freshness"),
    ({"freshness": " " + "x" * 40}, "invalid_freshness"),
    ({"date_after": "17.12.2026"}, "invalid_date_after"),
    ({"date_before": "2026-02-30"}, "invalid_date_before"),
    ({"freshness": "week", "date_after": "2026-12-01"}, "conflicting_time_filters"),
    ({"date_after": "2026-12-17", "date_before": "2026-12-01"}, "invalid_date_range"),
    ({"domain_filter": "https://example.org"}, "invalid_domain_filter"),
    ({"domain_filter": ["https://example.org"]}, "invalid_domain_filter"),
    ({"domain_filter": ["example.org/../secret"]}, "invalid_domain_filter"),
    ({"domain_filter": ["example.org?x=1"]}, "invalid_domain_filter"),
    ({"domain_filter": ["-example.org"]}, "unsupported_domain_denylist"),
    ({"domain_filter": ["*.example.org/docs"]}, "invalid_domain_filter"),
    ({"domain_filter": ["a" * 513]}, "invalid_domain_filter"),
    ({"domain_filter": [f"d{i}.example.org" for i in range(21)]}, "invalid_domain_filter"),
])
def test_parse_filters_rejects_invalid_values(kwargs, reason):
    with pytest.raises(server.ExaError) as caught:
        server._parse_search_filters(**kwargs)
    assert caught.value.reason == reason


def test_web_search_passes_filters_to_request_and_echoes_structured(monkeypatch):
    captured = {}

    class FakeRouter:
        async def search(self, request):
            captured["request"] = request
            return {"provider": "exa_direct", "results": [], "fallbacks": [],
                    "raw_text": "opaque"}

    monkeypatch.setattr(server, "_exa_router", lambda: FakeRouter())
    result = json.loads(asyncio.run(server.web_search(
        "q", 4, structured=True, date_after="2026-12-01", domain_filter=["example.org"]
    )))
    request = captured["request"]
    assert request.num_results == 4
    assert request.start_published_date == "2026-12-01T00:00:00.000Z"
    assert request.include_domains == ("example.org",)
    assert result["filters"]["date_after"] == "2026-12-01"
    assert "raw_text" not in result


def test_web_search_filter_error_returns_structured_error(monkeypatch):
    def fail():
        pytest.fail("router must not be called for invalid filters")
    monkeypatch.setattr(server, "_exa_router", fail)
    error = json.loads(asyncio.run(server.web_search("q", freshness="hour")))
    assert error == {"error": {"code": "EXA_INVALID_REQUEST", "http_status": None,
                               "reason": "invalid_freshness", "configuration_error": False}}
