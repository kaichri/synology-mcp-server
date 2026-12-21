"""Offline tests for M3 parallel multi-provider aggregation in search_router.py."""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
import random

import pytest

import exa_provider as exa
from search_providers import Capabilities, SearchProviderError
from search_router import (
    ProviderBreaker,
    SearchConfig,
    SearchRouter,
    capabilities_for,
    reset_breakers,
)
from search_usage import SearchUsageLedger

OWNER_A = hashlib.sha256(json.dumps(["owner", "client-1"]).encode()).hexdigest()
OWNER_B = hashlib.sha256(json.dumps(["other", "client-1"]).encode()).hexdigest()


class StubAdapter:
    def __init__(self, name: str, caps: Capabilities, handler):
        self.name = name
        self.caps = caps
        self.handler = handler
        self.calls = 0

    async def search(self, request: exa.SearchRequest, timeout: float) -> list[dict]:
        self.calls += 1
        res = self.handler(request, timeout)
        if asyncio.iscoroutine(res):
            return await res
        return res


class FakeExaDirect:
    name = "exa_direct"
    filter_capable = True

    def __init__(self, handler):
        self.handler = handler
        self.calls = 0

    async def search(self, request: exa.SearchRequest, *, deep: bool = False) -> dict:
        self.calls += 1
        res = self.handler(request)
        if asyncio.iscoroutine(res):
            res = await res
        return exa.envelope("exa_direct", res)

    async def contents(self, urls):
        return exa.envelope("exa_direct", [])


class FakeExaRemote:
    name = "exa_remote_mcp"
    filter_capable = False

    async def search(self, request: exa.SearchRequest, *, deep: bool = False) -> dict:
        return exa.envelope("exa_remote_mcp", [])

    async def contents(self, urls):
        return exa.envelope("exa_remote_mcp", [])


@pytest.fixture(autouse=True)
def _clean_breakers():
    reset_breakers()
    yield
    reset_breakers()


def _make_config(tmp_path, *, deepseek_daily=50, grants=None):
    return SearchConfig(
        multi_enabled=True,
        aggregation_enabled=True,
        grants=grants
        if grants is not None
        else frozenset({
            ("deepseek", OWNER_A),
            ("tavily_keyless", OWNER_A),
            ("parallel_keyless", OWNER_A),
        }),
        deepseek_key="secret-ds-key",
        deepseek_daily_limit=deepseek_daily,
        usage_database=str(tmp_path / "usage.sqlite3"),
    )


def test_aggregate_three_providers_and_100_completion_order_permutations(tmp_path):
    """K9: 100 permuted response timings yield byte-identical merged results."""

    async def run():
        cfg = _make_config(tmp_path)
        ledger = SearchUsageLedger(cfg.usage_database)
        ledger.unlock("deepseek", month_count=0)
        caps = capabilities_for(cfg)

        exa_rows = [
            {"url": "https://example.org/a", "title": "A-exa", "text": "Exa A", "published_at": "2026-12-01T00:00:00Z"},
            {"url": "https://example.org/b", "title": "B-exa", "text": "Exa B", "published_at": None},
            {"url": "https://example.org/c", "title": "C-exa", "text": "Exa C", "published_at": None},
        ]
        ds_rows = [
            {"url": "https://example.org/c", "title": "C-ds", "text": "DS C", "text_kind": "provider_summary", "published_at": None},
            {"url": "https://example.org/d", "title": "D-ds", "text": "DS D", "text_kind": "provider_summary", "published_at": None},
            {"url": "https://example.org/a?utm_source=ds", "title": "A-ds", "text": "DS A", "text_kind": "provider_summary", "published_at": None},
        ]
        tv_rows = [
            {"url": "https://example.org/c?fbclid=123", "title": "C-tv", "text": "TV C", "text_kind": "excerpt", "published_at": None},
            {"url": "https://example.org/e", "title": "E-tv", "text": "TV E", "text_kind": "excerpt", "published_at": None},
        ]

        rng = random.Random(42)
        baseline_bytes = None
        for i in range(100):
            delays = [rng.uniform(0.0, 0.004) for _ in range(3)]

            async def exa_h(req, d=delays[0]):
                await asyncio.sleep(d)
                return list(exa_rows)

            async def ds_h(req, t, d=delays[1]):
                await asyncio.sleep(d)
                return list(ds_rows)

            async def tv_h(req, t, d=delays[2]):
                await asyncio.sleep(d)
                return list(tv_rows)

            # Use a fresh unlocked ledger per run so 100 iterations don't hit minute limits
            run_ledger = SearchUsageLedger(tmp_path / f"perm_{i}.sqlite3")
            run_ledger.unlock("deepseek", month_count=0)

            router = SearchRouter(
                cfg,
                exa_config=exa.Config(key="exa-k", mode="auto"),
                exa_router_factory=lambda c, h=exa_h: exa.ExaRouter(c, FakeExaRemote(), direct=FakeExaDirect(h)),
                adapters={
                    "deepseek": StubAdapter("deepseek", caps["deepseek"], ds_h),
                    "tavily_keyless": StubAdapter("tavily_keyless", caps["tavily_keyless"], tv_h),
                },
                ledger=run_ledger,
            )
            res = await router.search_multi(
                exa.SearchRequest("test", num_results=5),
                ["exa_direct", "deepseek", "tavily_keyless"],
                identity=OWNER_A,
            )
            assert res["mode"] == "aggregate"
            assert res["partial"] is False
            assert res["untrusted"] is True
            assert "content" not in res
            # Strip timing fields and compare serialized results byte-for-byte
            encoded = json.dumps(res["results"], ensure_ascii=False, sort_keys=True)
            if baseline_bytes is None:
                baseline_bytes = encoded
            else:
                assert encoded == baseline_bytes

    asyncio.run(run())


def test_partial_results_empty_results_and_all_failed_matrix(tmp_path):
    """K10: provider failures keep other valid results with partial=True; empty list is success."""

    async def run():
        cfg = _make_config(tmp_path)
        ledger = SearchUsageLedger(cfg.usage_database)
        ledger.unlock("deepseek", month_count=0)
        caps = capabilities_for(cfg)

        # Case 1: DeepSeek fails (429), Tavily succeeds -> partial=True
        def fail_429(req, t):
            raise SearchProviderError("SEARCH_PROVIDER_RATE_LIMITED", http_status=429)

        ds_fail = StubAdapter("deepseek", caps["deepseek"], fail_429)
        tv_ok = StubAdapter(
            "tavily_keyless",
            caps["tavily_keyless"],
            lambda req, t: [{"url": "https://example.org/ok", "title": "OK", "text": "Hit", "text_kind": "excerpt", "published_at": None}],
        )
        router = SearchRouter(cfg, adapters={"deepseek": ds_fail, "tavily_keyless": tv_ok}, ledger=ledger)
        r1 = await router.search_multi(exa.SearchRequest("q"), ["deepseek", "tavily_keyless"], identity=OWNER_A)
        assert r1["mode"] == "aggregate"
        assert r1["partial"] is True
        assert len(r1["results"]) == 1
        assert r1["results"][0]["url"] == "https://example.org/ok"
        assert r1["attempts"][0]["code"] == "SEARCH_PROVIDER_RATE_LIMITED"
        assert r1["attempts"][1]["outcome"] == "ok"

        # Case 2: Both return genuine empty lists -> partial=False, results=[] (NOT an error)
        reset_breakers()
        ds_empty = StubAdapter("deepseek", caps["deepseek"], lambda req, t: [])
        tv_empty = StubAdapter("tavily_keyless", caps["tavily_keyless"], lambda req, t: [])
        router2 = SearchRouter(cfg, adapters={"deepseek": ds_empty, "tavily_keyless": tv_empty}, ledger=ledger)
        r2 = await router2.search_multi(exa.SearchRequest("q"), ["deepseek", "tavily_keyless"], identity=OWNER_A)
        assert "error" not in r2
        assert r2["partial"] is False
        assert r2["results"] == []

        # Case 3: Both fail -> SEARCH_ALL_PROVIDERS_FAILED
        tv_fail = StubAdapter(
            "tavily_keyless",
            caps["tavily_keyless"],
            lambda req, t: (_ for _ in ()).throw(SearchProviderError("SEARCH_PROVIDER_UNAVAILABLE", http_status=503)),
        )
        router3 = SearchRouter(cfg, adapters={"deepseek": ds_fail, "tavily_keyless": tv_fail}, ledger=ledger)
        r3 = await router3.search_multi(exa.SearchRequest("q"), ["deepseek", "tavily_keyless"], identity=OWNER_A)
        assert r3["error"]["code"] == "SEARCH_ALL_PROVIDERS_FAILED"
        assert len(r3["error"]["attempts"]) == 2

    asyncio.run(run())


def test_strict_date_filter_partial_filtered_out_in_aggregate(tmp_path):
    """If one provider's rows are all undated (filtered_out), the other provider's dated rows survive."""

    async def run():
        cfg = _make_config(tmp_path)
        ledger = SearchUsageLedger(cfg.usage_database)
        ledger.unlock("deepseek", month_count=0)
        caps = capabilities_for(cfg)

        ds_undated = StubAdapter(
            "deepseek",
            caps["deepseek"],
            lambda req, t: [{"url": "https://example.org/nodate", "title": "NoDate", "text": "x", "text_kind": "provider_summary", "published_at": None}],
        )
        exa_dated = FakeExaDirect(
            lambda req: [{"url": "https://example.org/dated", "title": "Dated", "text": "y", "published_at": "2026-11-05T00:00:00Z"}]
        )
        router = SearchRouter(
            cfg,
            exa_config=exa.Config(key="k", mode="auto"),
            exa_router_factory=lambda c: exa.ExaRouter(c, FakeExaRemote(), direct=exa_dated),
            adapters={"deepseek": ds_undated},
            ledger=ledger,
        )
        req = exa.SearchRequest("q", start_published_date="2026-11-01T00:00:00.000Z")
        res = await router.search_multi(req, ["exa_direct", "deepseek"], identity=OWNER_A)
        assert res["partial"] is True
        assert [r["url"] for r in res["results"]] == ["https://example.org/dated"]
        assert res["attempts"][1]["outcome"] == "filtered_out"
        assert res["attempts"][1]["code"] == "SEARCH_FILTER_UNVERIFIABLE"

    asyncio.run(run())


def test_budget_exhausted_corrupt_ledger_and_concurrent_aggregate_budget(tmp_path):
    """Budget exhaustion / corrupt DB fail-closed for new providers while Exa still returns partial results."""

    async def run():
        # 1. Corrupt ledger: DeepSeek fails closed (0 calls), Exa still succeeds with partial=True
        corrupt_db = tmp_path / "corrupt.sqlite3"
        corrupt_db.write_bytes(b"corrupted-not-sqlite")
        cfg_corrupt = SearchConfig(
            multi_enabled=True,
            aggregation_enabled=True,
            grants=frozenset({("deepseek", OWNER_A)}),
            deepseek_key="k",
            usage_database=str(corrupt_db),
        )
        caps = capabilities_for(cfg_corrupt)
        ds = StubAdapter("deepseek", caps["deepseek"], lambda req, t: [])
        exa_dir = FakeExaDirect(lambda req: [{"url": "https://example.org/e", "title": "E", "text": "ok", "published_at": None}])
        router_corrupt = SearchRouter(
            cfg_corrupt,
            exa_config=exa.Config(key="k", mode="auto"),
            exa_router_factory=lambda c: exa.ExaRouter(c, FakeExaRemote(), direct=exa_dir),
            adapters={"deepseek": ds},
        )
        res = await router_corrupt.search_multi(exa.SearchRequest("q"), ["exa_direct", "deepseek"], identity=OWNER_A)
        assert res["partial"] is True
        assert ds.calls == 0
        assert res["attempts"][1]["code"] == "SEARCH_BUDGET_UNAVAILABLE"

        # 2. Concurrent aggregations against DeepSeek daily limit = 1: only 1 DeepSeek call executes
        cfg_tight = _make_config(tmp_path, deepseek_daily=1)
        ledger = SearchUsageLedger(cfg_tight.usage_database)
        ledger.unlock("deepseek", month_count=0)
        ds2 = StubAdapter(
            "deepseek",
            capabilities_for(cfg_tight)["deepseek"],
            lambda req, t: [{"url": "https://example.org/ds", "title": "DS", "text": "d", "text_kind": "provider_summary", "published_at": None}],
        )
        tv2 = StubAdapter(
            "tavily_keyless",
            capabilities_for(cfg_tight)["tavily_keyless"],
            lambda req, t: [{"url": "https://example.org/tv", "title": "TV", "text": "t", "text_kind": "excerpt", "published_at": None}],
        )
        router_tight = SearchRouter(cfg_tight, adapters={"deepseek": ds2, "tavily_keyless": tv2}, ledger=ledger)
        r_a, r_b = await asyncio.gather(
            router_tight.search_multi(exa.SearchRequest("q1"), ["deepseek", "tavily_keyless"], identity=OWNER_A),
            router_tight.search_multi(exa.SearchRequest("q2"), ["deepseek", "tavily_keyless"], identity=OWNER_A),
        )
        assert ds2.calls == 1
        assert tv2.calls == 2
        partials = sorted([r_a["partial"], r_b["partial"]])
        assert partials == [False, True]

    asyncio.run(run())


def test_precheck_rejects_ungranted_or_unsupported_filter_whole_call(tmp_path):
    async def run():
        cfg = _make_config(tmp_path, grants=frozenset({("tavily_keyless", OWNER_A)}))
        caps = capabilities_for(cfg)
        tv = StubAdapter("tavily_keyless", caps["tavily_keyless"], lambda req, t: [])
        ds = StubAdapter("deepseek", caps["deepseek"], lambda req, t: [])
        router = SearchRouter(cfg, adapters={"tavily_keyless": tv, "deepseek": ds})

        # DeepSeek not granted -> whole call rejected, 0 calls
        r1 = await router.search_multi(exa.SearchRequest("q"), ["tavily_keyless", "deepseek"], identity=OWNER_A)
        assert r1["error"]["code"] == "SEARCH_PROVIDER_NOT_PERMITTED"
        assert tv.calls == 0 and ds.calls == 0

        # Unsupported date filter on Tavily -> whole call rejected, 0 calls
        cfg_both = _make_config(tmp_path)
        router_both = SearchRouter(cfg_both, adapters={"tavily_keyless": tv, "deepseek": ds})
        r2 = await router_both.search_multi(
            exa.SearchRequest("q", start_published_date="2026-11-01T00:00:00.000Z"),
            ["deepseek", "tavily_keyless"],
            identity=OWNER_A,
            filters_echo={"date_after": "2026-11-01"},
        )
        assert r2["error"]["code"] == "SEARCH_FILTER_UNSUPPORTED"
        assert "tavily_keyless" in r2["error"]["unsupported"]
        assert tv.calls == 0 and ds.calls == 0

    asyncio.run(run())


def test_aggregate_cancellation_releases_resources_and_keeps_ledger_reservation(tmp_path):
    """K8: cancellation stops all tasks, releases probes/semaphores, and never refunds budget."""

    async def run():
        cfg = _make_config(tmp_path)
        ledger = SearchUsageLedger(cfg.usage_database)
        ledger.unlock("deepseek", month_count=0)
        caps = capabilities_for(cfg)

        started = asyncio.Event()
        cancelled_count = 0

        async def slow_handler(req, timeout):
            nonlocal cancelled_count
            started.set()
            try:
                await asyncio.sleep(5)
            except asyncio.CancelledError:
                cancelled_count += 1
                raise
            return []

        ds = StubAdapter("deepseek", caps["deepseek"], slow_handler)
        tv = StubAdapter("tavily_keyless", caps["tavily_keyless"], slow_handler)
        router = SearchRouter(cfg, adapters={"deepseek": ds, "tavily_keyless": tv}, ledger=ledger)

        task = asyncio.create_task(
            router.search_multi(exa.SearchRequest("q"), ["deepseek", "tavily_keyless"], identity=OWNER_A)
        )
        await started.wait()
        await asyncio.sleep(0.02)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert cancelled_count == 2
        # Reservation stays counted (conservative billing)
        st = ledger.status()
        month_p = st["utc_periods"]["month"]
        assert st["usage"]["deepseek"][month_p]["count"] == 1

        # Resources (semaphores + probes) were cleanly released: follow-up call succeeds immediately
        ds_fast = StubAdapter("deepseek", caps["deepseek"], lambda r, t: [])
        tv_fast = StubAdapter("tavily_keyless", caps["tavily_keyless"], lambda r, t: [])
        router2 = SearchRouter(cfg, adapters={"deepseek": ds_fast, "tavily_keyless": tv_fast}, ledger=ledger)
        r_next = await router2.search_multi(exa.SearchRequest("q2"), ["deepseek", "tavily_keyless"], identity=OWNER_A)
        assert "error" not in r_next and r_next["results"] == []

    asyncio.run(run())


def test_aggregate_telemetry_canary_clean(tmp_path):
    async def run():
        cfg = _make_config(tmp_path)
        ledger = SearchUsageLedger(cfg.usage_database)
        ledger.unlock("deepseek", month_count=0)
        caps = capabilities_for(cfg)

        canary_q = "agg-canary-query-77b"
        canary_url = "https://agg-canary-77b.invalid/secret-path"
        ds = StubAdapter("deepseek", caps["deepseek"], lambda r, t: [{"url": canary_url, "title": "agg-canary-title", "text": "x", "text_kind": "provider_summary", "published_at": None}])
        tv = StubAdapter("tavily_keyless", caps["tavily_keyless"], lambda r, t: [{"url": canary_url, "title": "agg-canary-title", "text": "y", "text_kind": "excerpt", "published_at": None}])
        router = SearchRouter(cfg, adapters={"deepseek": ds, "tavily_keyless": tv}, ledger=ledger)

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        logger = logging.getLogger("ck_mcp.search")
        prev = logger.level
        logger.setLevel(logging.DEBUG)
        logger.addHandler(handler)
        try:
            res = await router.search_multi(exa.SearchRequest(canary_q), ["deepseek", "tavily_keyless"], identity=OWNER_A)
            assert len(res["results"]) == 1
        finally:
            logger.removeHandler(handler)
            logger.setLevel(prev)

        text = stream.getvalue()
        assert "mode=aggregate" in text
        for forbidden in (canary_q, canary_url, "agg-canary-77b.invalid", "agg-canary-title", OWNER_A, "secret-ds-key"):
            assert forbidden not in text

    asyncio.run(run())
