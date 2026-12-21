"""Offline tests for search_router.py, web_search_multi, gates, filters, breakers, and E5 auto-fallback."""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
from pathlib import Path

import pytest

import exa_provider as exa
import listeners
import server
from search_providers import Capabilities, SearchProviderError
from search_router import (
    ProviderBreaker,
    SearchConfig,
    SearchRouter,
    capabilities_for,
    check_filter_capabilities,
    reset_breakers,
    validate_rows_strict,
)
from search_usage import SearchUsageLedger
from test_oauth import (  # noqa: F401
    BASE,
    CLIENT,
    META,
    apps,
    auth_params,
    config,
    initialize,
    password_hash,
    rpc_response,
    tokens,
    tools_list,
)

OWNER_A = hashlib.sha256(json.dumps(["owner", CLIENT]).encode()).hexdigest()
OWNER_B = hashlib.sha256(json.dumps(["other", CLIENT]).encode()).hexdigest()


class StubAdapter:
    def __init__(self, name: str, caps: Capabilities, handler):
        self.name = name
        self.caps = caps
        self.handler = handler
        self.calls = 0

    async def search(self, request: exa.SearchRequest, timeout: float) -> list[dict]:
        self.calls += 1
        result = self.handler(request, timeout)
        if asyncio.iscoroutine(result):
            return await result
        return result


@pytest.fixture(autouse=True)
def _clean_breakers():
    reset_breakers()
    yield
    reset_breakers()


# ------------------------------------------------------------------
# Schema & Visibility / Access Control (K1, K2)
# ------------------------------------------------------------------


def test_web_search_multi_schema_snapshot_and_default_invisibility(apps):
    lan, public, _ = apps
    # Default: SEARCH_MULTI_ENABLED is unset -> hidden everywhere (39/33/29)
    admin_token = tokens(public, scope="mcp:read mcp:admin:read mcp:admin:write offline_access")["access_token"]
    normal_token = tokens(public, scope="mcp:read mcp:write offline_access")["access_token"]

    lan_tools, _ = tools_list(lan)
    public_tools, _ = tools_list(public, admin_token)
    normal_tools, _ = tools_list(public, normal_token)

    assert len(public_tools) == 39
    assert len(normal_tools) == 33
    assert len(lan_tools) == 29
    assert "web_search_multi" not in {t["name"] for t in public_tools}
    assert "web_search_multi" not in {t["name"] for t in lan_tools}

    # Check snapshot of web_search_multi itself
    all_tools = asyncio.run(server.mcp.list_tools())
    multi = next(t for t in all_tools if t.name == "web_search_multi").model_dump(by_alias=True, exclude_none=True)
    expected = json.loads(Path("tests/web_search_multi_schema.json").read_text(encoding="utf-8"))
    for key in ("name", "inputSchema", "outputSchema", "annotations"):
        assert multi[key] == expected[key]


def test_web_search_multi_visible_only_on_oauth_when_enabled(apps, monkeypatch):
    monkeypatch.setenv("SEARCH_MULTI_ENABLED", "true")
    lan, public, _ = apps
    normal_token = tokens(public, scope="mcp:read mcp:write offline_access")["access_token"]

    lan_tools, _ = tools_list(lan)
    normal_tools, _ = tools_list(public, normal_token)

    assert "web_search_multi" not in {t["name"] for t in lan_tools}
    assert len(lan_tools) == 29
    assert "web_search_multi" in {t["name"] for t in normal_tools}
    assert len(normal_tools) == 34


def test_direct_call_blocked_on_lan_openclaw_legacy_and_disabled_oauth(apps, monkeypatch):
    lan, public, oauth = apps
    # 1. LAN direct call while disabled (and even if enabled) -> blocked by OAUTH_ONLY
    monkeypatch.setenv("SEARCH_MULTI_ENABLED", "true")
    _, lan_headers = tools_list(lan)
    lan_resp = rpc_response(
        lan.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "web_search_multi", "arguments": {"query": "test", "providers": ["tavily_keyless"]}},
            },
            headers=lan_headers,
        )
    )
    assert lan_resp["result"]["isError"] is True
    assert "authenticated OAuth listener" in lan_resp["result"]["content"][0]["text"]

    # 2. OAuth direct call when SEARCH_MULTI_ENABLED is false -> SEARCH_PROVIDER_DISABLED
    monkeypatch.setenv("SEARCH_MULTI_ENABLED", "false")
    token = tokens(public, scope="mcp:read")["access_token"]
    _, pub_headers = tools_list(public, token)
    pub_resp = rpc_response(
        public.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "web_search_multi", "arguments": {"query": "test", "providers": ["tavily_keyless"]}},
            },
            headers=pub_headers,
        )
    )
    payload = json.loads(pub_resp["result"]["content"][0]["text"])
    assert payload["error"]["code"] == "SEARCH_PROVIDER_DISABLED"
    assert "content" not in payload

    # 3. OAuth enabled but without provider grant -> SEARCH_PROVIDER_NOT_PERMITTED
    monkeypatch.setenv("SEARCH_MULTI_ENABLED", "true")
    monkeypatch.delenv("SEARCH_PROVIDER_GRANTS", raising=False)
    pub_resp2 = rpc_response(
        public.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "web_search_multi", "arguments": {"query": "test", "providers": ["tavily_keyless"]}},
            },
            headers=pub_headers,
        )
    )
    payload2 = json.loads(pub_resp2["result"]["content"][0]["text"])
    assert payload2["error"]["code"] == "SEARCH_PROVIDER_NOT_PERMITTED"


def test_openclaw_search_endpoint_blocks_web_search_multi(config, monkeypatch):
    monkeypatch.setenv("SEARCH_MULTI_ENABLED", "true")
    from starlette.testclient import TestClient

    cfg = config.__class__(**{**config.__dict__, "openclaw_search_token": "tok-" + "x" * 36})
    lan_app, _, oauth = listeners.create_apps(server.mcp, cfg)
    try:
        with TestClient(lan_app, base_url="http://localhost:8000") as client:
            headers = {
                "Accept": "application/json, text/event-stream",
                "Authorization": f"Bearer {cfg.openclaw_search_token}",
            }
            init_resp = client.post(
                "/openclaw/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "openclaw", "version": "1"},
                    },
                },
                headers=headers,
            )
            headers["Mcp-Session-Id"] = init_resp.headers["mcp-session-id"]
            client.post("/openclaw/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers)
            list_resp = rpc_response(
                client.post("/openclaw/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers)
            )
            names = {t["name"] for t in list_resp["result"]["tools"]}
            assert names == {"web_search", "web_fetch"}

            call_resp = rpc_response(
                client.post(
                    "/openclaw/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "web_search_multi", "arguments": {"query": "q", "providers": ["tavily_keyless"]}},
                    },
                    headers=headers,
                )
            )
            assert call_resp["result"]["isError"] is True
            assert "restricted to CK MCP web_search and web_fetch" in call_resp["result"]["content"][0]["text"]
    finally:
        oauth.store.close()


# ------------------------------------------------------------------
# Configuration & Multi-Provider M2 Rejection
# ------------------------------------------------------------------


def test_config_validation_rejects_deepseek_in_auto_fallbacks_and_bad_limits(monkeypatch):
    monkeypatch.setenv("SEARCH_AUTO_FALLBACKS", "deepseek")
    cfg = SearchConfig.from_env()
    assert cfg.config_error is True
    assert cfg.config_error_reason == "invalid_auto_fallbacks"

    monkeypatch.setenv("SEARCH_AUTO_FALLBACKS", "tavily_keyless,parallel_keyless")
    assert SearchConfig.from_env().config_error is True

    monkeypatch.delenv("SEARCH_AUTO_FALLBACKS", raising=False)
    monkeypatch.setenv("DEEPSEEK_SEARCH_MONTHLY_LIMIT", "3001")
    assert SearchConfig.from_env().config_error is True

    monkeypatch.setenv("DEEPSEEK_SEARCH_MONTHLY_LIMIT", "3000")
    monkeypatch.setenv("SEARCH_PAID_MONTHLY_LIMIT_USD", "2.26")
    assert SearchConfig.from_env().config_error is True

    monkeypatch.setenv("SEARCH_PAID_MONTHLY_LIMIT_USD", "2.25")
    monkeypatch.setenv("DEEPSEEK_SEARCH_DAILY_LIMIT", "100")
    assert SearchConfig.from_env().config_error is False


def test_multi_provider_calls_explicitly_rejected_in_m2(tmp_path):
    async def run():
        cfg = SearchConfig(
            multi_enabled=True,
            aggregation_enabled=False,
            grants=frozenset({("deepseek", OWNER_A), ("tavily_keyless", OWNER_A)}),
            deepseek_key="k",
            usage_database=str(tmp_path / "u.sqlite3"),
        )
        router = SearchRouter(cfg)
        req = exa.SearchRequest("test")

        r1 = await router.search_multi(req, ["exa_direct", "deepseek"], identity=OWNER_A)
        assert r1["error"]["code"] == "SEARCH_AGGREGATION_DISABLED"

        r_dup = await router.search_multi(req, ["deepseek", "deepseek"], identity=OWNER_A)
        assert r_dup["error"]["code"] == "SEARCH_INVALID_REQUEST"

        cfg_agg = SearchConfig(**{**cfg.__dict__, "aggregation_enabled": True})
        router_agg = SearchRouter(cfg_agg)
        r_same = await router_agg.search_multi(req, ["exa_direct", "exa_remote_mcp"], identity=OWNER_A)
        assert r_same["error"]["code"] == "SEARCH_PROVIDERS_NOT_INDEPENDENT"

    asyncio.run(run())


# ------------------------------------------------------------------
# Explicit Single-Provider Selection, Filters (E4), Capabilities (K3, K4)
# ------------------------------------------------------------------


def test_explicit_single_provider_no_fallback_and_strict_date_filter(tmp_path):
    async def run():
        db = tmp_path / "usage.sqlite3"
        ledger = SearchUsageLedger(db)
        ledger.unlock("deepseek", month_count=0)

        cfg = SearchConfig(
            multi_enabled=True,
            grants=frozenset({("deepseek", OWNER_A), ("tavily_keyless", OWNER_A)}),
            deepseek_key="secret-key",
            usage_database=str(db),
        )
        caps = capabilities_for(cfg)

        ds_adapter = StubAdapter(
            "deepseek",
            caps["deepseek"],
            lambda req, t: [
                {"url": "https://docs.example.org/ok", "title": "OK", "text": "Good", "text_kind": "provider_summary", "published_at": "2026-11-03T00:00:00Z"},
                {"url": "https://docs.example.org/undated", "title": "NoDate", "text": "No", "text_kind": "provider_summary", "published_at": None},
                {"url": "https://docs.example.org/on-before", "title": "BeforeDay", "text": "Excl", "text_kind": "provider_summary", "published_at": "2026-11-10"},
                {"url": "https://other.example.org/bad-dom", "title": "BadDom", "text": "Dom", "text_kind": "provider_summary", "published_at": "2026-11-05T00:00:00Z"},
            ],
        )
        tv_adapter = StubAdapter("tavily_keyless", caps["tavily_keyless"], lambda req, t: [])

        router = SearchRouter(cfg, adapters={"deepseek": ds_adapter, "tavily_keyless": tv_adapter}, ledger=ledger)
        req = exa.SearchRequest(
            "asyncio timeouts",
            num_results=5,
            start_published_date="2026-11-01T00:00:00.000Z",
            end_published_date="2026-11-10T00:00:00.000Z",
            include_domains=("docs.example.org",),
        )
        res = await router.search_multi(req, ["deepseek"], identity=OWNER_A)
        assert ds_adapter.calls == 1
        assert tv_adapter.calls == 0
        assert res["mode"] == "single"
        assert res["partial"] is False
        assert res["untrusted"] is True
        assert "content" not in res
        assert len(res["results"]) == 1
        assert res["results"][0]["url"] == "https://docs.example.org/ok"
        assert res["results"][0]["sources"] == [
            {"provider": "deepseek", "rank": 1, "url": "https://docs.example.org/ok", "published_at": "2026-11-03T00:00:00Z"}
        ]
        assert res["attempts"][0]["dropped"] == {"undated": 1, "outside_date_range": 1, "domain_mismatch": 1}
        assert res["attempts"][0]["reserved_cost_usd"] == 0.00075

        res_unauth = await router.search_multi(req, ["deepseek"], identity=OWNER_B)
        assert res_unauth["error"]["code"] == "SEARCH_PROVIDER_NOT_PERMITTED"
        assert ds_adapter.calls == 1

    asyncio.run(run())


def test_unsupported_filters_and_deepseek_operator_conflict_zero_calls_zero_reservations(tmp_path):
    async def run():
        db = tmp_path / "usage.sqlite3"
        ledger = SearchUsageLedger(db)
        ledger.unlock("deepseek", month_count=0)
        cfg = SearchConfig(
            multi_enabled=True,
            grants=frozenset({("deepseek", OWNER_A), ("tavily_keyless", OWNER_A), ("parallel_keyless", OWNER_A)}),
            deepseek_key="k",
            usage_database=str(db),
        )
        caps = capabilities_for(cfg)
        tv = StubAdapter("tavily_keyless", caps["tavily_keyless"], lambda req, t: [])
        pa = StubAdapter("parallel_keyless", caps["parallel_keyless"], lambda req, t: [])
        ds = StubAdapter("deepseek", caps["deepseek"], lambda req, t: [])
        router = SearchRouter(cfg, adapters={"tavily_keyless": tv, "parallel_keyless": pa, "deepseek": ds}, ledger=ledger)

        req_date = exa.SearchRequest("q", start_published_date="2026-11-01T00:00:00.000Z")
        r1 = await router.search_multi(req_date, ["tavily_keyless"], identity=OWNER_A, filters_echo={"freshness": "week"})
        assert r1["error"]["code"] == "SEARCH_FILTER_UNSUPPORTED"
        assert "freshness" in r1["error"]["unsupported"]["tavily_keyless"]
        assert tv.calls == 0

        req_2dom = exa.SearchRequest("q", include_domains=("a.example.org", "b.example.org"))
        r2 = await router.search_multi(req_2dom, ["parallel_keyless"], identity=OWNER_A)
        assert r2["error"]["code"] == "SEARCH_FILTER_UNSUPPORTED"
        assert pa.calls == 0

        req_path = exa.SearchRequest("q", include_domains=("a.example.org/docs",))
        r3 = await router.search_multi(req_path, ["deepseek"], identity=OWNER_A)
        assert r3["error"]["code"] == "SEARCH_FILTER_UNSUPPORTED"
        assert ds.calls == 0

        req_conflict = exa.SearchRequest("python OR rust", include_domains=("docs.python.org",))
        r4 = await router.search_multi(req_conflict, ["deepseek"], identity=OWNER_A)
        assert r4["error"]["code"] == "SEARCH_INVALID_REQUEST"
        assert r4["error"]["reason"] == "query_operator_conflict"
        assert ds.calls == 0

        st = ledger.status()
        assert st["usage"].get("tavily_keyless") is None
        assert st["usage"].get("parallel_keyless") is None
        month_p = st["utc_periods"]["month"]
        assert st["usage"]["deepseek"][month_p]["count"] == 0

    asyncio.run(run())


def test_exa_provider_operator_boundary_enforced():
    async def run():
        cfg = SearchConfig(multi_enabled=True)
        router_direct_only = SearchRouter(cfg, exa_config=exa.Config(key="k", mode="direct"))
        r1 = await router_direct_only.search_multi(exa.SearchRequest("q"), ["exa_remote_mcp"], identity=OWNER_A)
        assert r1["error"]["code"] == "SEARCH_PROVIDER_DISABLED"
        assert r1["error"]["reason"] == "exa_provider_policy"

        router_remote_only = SearchRouter(cfg, exa_config=exa.Config(key="", mode="remote_mcp"))
        r2 = await router_remote_only.search_multi(exa.SearchRequest("q"), ["exa_direct"], identity=OWNER_A)
        assert r2["error"]["code"] == "SEARCH_PROVIDER_DISABLED"
        assert r2["error"]["reason"] == "exa_provider_policy"

    asyncio.run(run())


# ------------------------------------------------------------------
# ProviderBreaker, Deadline (K7), Cancellation (K8), Envelope Bounding
# ------------------------------------------------------------------


def test_provider_breaker_cooldowns_and_half_open_probe():
    now = [100.0]
    b = ProviderBreaker(is_keyless=True, clock=lambda: now[0])

    # 3 consecutive timeouts open for 120s
    b.record(SearchProviderError("SEARCH_PROVIDER_TIMEOUT"))
    b.record(SearchProviderError("SEARCH_PROVIDER_UNAVAILABLE"))
    assert b.check() is None
    b.record(SearchProviderError("SEARCH_PROVIDER_TIMEOUT"))
    with pytest.raises(SearchProviderError) as exc:
        b.check()
    assert exc.value.code == "SEARCH_PROVIDER_COOLDOWN"

    # After 120s -> half-open probe; second concurrent caller gets cooldown
    now[0] += 121.0
    probe = b.check()
    assert probe is not None
    with pytest.raises(SearchProviderError):
        b.check()
    b.succeed(probe)
    assert b.check() is None

    # Keyless invalid response opens for 3600s
    b.record(SearchProviderError("SEARCH_PROVIDER_INVALID_RESPONSE"))
    with pytest.raises(SearchProviderError):
        b.check()
    now[0] += 3599.0
    with pytest.raises(SearchProviderError):
        b.check()
    now[0] += 2.0
    p2 = b.check()
    assert p2 is not None
    b.release(p2)


def test_deadline_skip_under_5s_and_cancellation_releases_probe(tmp_path):
    async def run():
        db = tmp_path / "u.sqlite3"
        ledger = SearchUsageLedger(db)
        cfg = SearchConfig(multi_enabled=True, grants=frozenset({("tavily_keyless", OWNER_A)}), usage_database=str(db))
        caps = capabilities_for(cfg)

        started_evt = asyncio.Event()
        cancelled = False

        async def slow_handler(req, timeout):
            nonlocal cancelled
            started_evt.set()
            try:
                await asyncio.sleep(5)
            except asyncio.CancelledError:
                cancelled = True
                raise
            return []

        adapter = StubAdapter("tavily_keyless", caps["tavily_keyless"], slow_handler)
        clock = [1000.0]
        router = SearchRouter(cfg, adapters={"tavily_keyless": adapter}, ledger=ledger, clock=lambda: clock[0])

        dl_short = exa.Deadline(6.0, clock=lambda: clock[0])
        r_skip = await router.search_multi(exa.SearchRequest("q"), ["tavily_keyless"], identity=OWNER_A, deadline=dl_short)
        assert r_skip["error"]["code"] == "SEARCH_PROVIDER_TIMEOUT"
        assert r_skip["error"]["reason"] == "skipped_deadline"
        assert adapter.calls == 0

        task = asyncio.create_task(router.search_multi(exa.SearchRequest("q"), ["tavily_keyless"], identity=OWNER_A))
        await started_evt.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert cancelled is True
        assert adapter.calls == 1

    asyncio.run(run())


def test_envelope_bounded_to_60000_chars(tmp_path):
    async def run():
        db = tmp_path / "u.sqlite3"
        ledger = SearchUsageLedger(db)
        cfg = SearchConfig(multi_enabled=True, grants=frozenset({("tavily_keyless", OWNER_A)}), usage_database=str(db))
        caps = capabilities_for(cfg)
        big_rows = [
            {
                "url": f"https://example.org/p{i}",
                "title": "T" * 400,
                "text": "X" * 1500,
                "text_kind": "excerpt",
                "published_at": None,
            }
            for i in range(20)
        ]
        router = SearchRouter(
            cfg,
            adapters={"tavily_keyless": StubAdapter("tavily_keyless", caps["tavily_keyless"], lambda r, t: big_rows)},
            ledger=ledger,
        )
        res = await router.search_multi(exa.SearchRequest("q", num_results=20), ["tavily_keyless"], identity=OWNER_A)
        assert len(json.dumps(res, ensure_ascii=False)) <= 60_000

    asyncio.run(run())


def test_auto_fallback_matrix_and_identity_gate(tmp_path):
    async def run():
        db = tmp_path / "u.sqlite3"
        ledger = SearchUsageLedger(db)
        cfg = SearchConfig(
            multi_enabled=False,
            grants=frozenset({("tavily_keyless", OWNER_A)}),
            auto_fallbacks=("tavily_keyless",),
            usage_database=str(db),
        )
        caps = capabilities_for(cfg)
        tv = StubAdapter(
            "tavily_keyless",
            caps["tavily_keyless"],
            lambda req, t: [
                {"url": "https://example.org/fb", "title": "FB", "text": "Fallback hit", "text_kind": "excerpt", "published_at": None}
            ],
        )
        router = SearchRouter(cfg, adapters={"tavily_keyless": tv}, ledger=ledger)
        req = exa.SearchRequest("public query")

        for code in ("EXA_AUTH_ERROR", "EXA_INVALID_REQUEST", "SEARCH_FILTER_UNVERIFIABLE", "EXA_UNKNOWN_ERROR"):
            fb = await router.maybe_auto_fallback(
                exa.ExaError(code), req, identity=OWNER_A, deadline=exa.Deadline(30.0)
            )
            assert fb is None
        assert tv.calls == 0

        fb_lan = await router.maybe_auto_fallback(
            exa.ExaError("EXA_RATE_LIMITED"), req, identity=None, deadline=exa.Deadline(30.0)
        )
        assert fb_lan is None and tv.calls == 0

        fb_short = await router.maybe_auto_fallback(
            exa.ExaError("EXA_TIMEOUT"), req, identity=OWNER_A, deadline=exa.Deadline(6.0)
        )
        assert fb_short is None and tv.calls == 0

        for code in ("EXA_TIMEOUT", "EXA_RATE_LIMITED", "EXA_UNAVAILABLE", "EXA_QUOTA_EXHAUSTED"):
            fb_ok = await router.maybe_auto_fallback(
                exa.ExaError(code), req, identity=OWNER_A, deadline=exa.Deadline(20.0)
            )
            assert fb_ok is not None
            assert fb_ok["provider"] == "tavily_keyless"
            assert fb_ok["results"][0]["url"] == "https://example.org/fb"

    asyncio.run(run())


def test_telemetry_canary_contains_no_sensitive_data(tmp_path):
    async def run():
        db = tmp_path / "u.sqlite3"
        ledger = SearchUsageLedger(db)
        ledger.unlock("deepseek", month_count=0)

        canary_query = "canary-secret-query-9f8e"
        canary_domain = "canary-domain-9f8e.invalid"
        canary_url = f"https://{canary_domain}/canary-path-9f8e"
        canary_key = "canary-api-key-9f8e"

        cfg = SearchConfig(
            multi_enabled=True,
            grants=frozenset({("deepseek", OWNER_A)}),
            deepseek_key=canary_key,
            usage_database=str(db),
        )
        caps = capabilities_for(cfg)
        ds = StubAdapter(
            "deepseek",
            caps["deepseek"],
            lambda req, t: [
                {"url": canary_url, "title": "canary-title-9f8e", "text": "body", "text_kind": "provider_summary", "published_at": None}
            ],
        )
        router = SearchRouter(cfg, adapters={"deepseek": ds}, ledger=ledger)

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        logger = logging.getLogger("ck_mcp.search")
        prev_level = logger.level
        logger.setLevel(logging.DEBUG)
        logger.addHandler(handler)
        try:
            res = await router.search_multi(
                exa.SearchRequest(canary_query, include_domains=(canary_domain,)),
                ["deepseek"],
                identity=OWNER_A,
            )
            assert len(res["results"]) == 1
        finally:
            logger.removeHandler(handler)
            logger.setLevel(prev_level)

        logged = stream.getvalue()
        assert "search_router" in logged
        for forbidden in (canary_query, canary_domain, canary_url, canary_key, OWNER_A, "canary-title-9f8e"):
            assert forbidden not in logged

    asyncio.run(run())
