"""Independent M4 delta review for v0.5.0: offline, synthetic, no provider calls.

The first section confirms guarantees. The second holds one regression test per
finding. They were strict xfails on the reviewed source and pass since M4.1;
their assertions are unchanged. M4-02 stays an accepted, documented limit.
Reports: docs/reports/web-search-v0.5.0-m4-independent-review.md,
docs/reports/web-search-v0.5.0-m4.1-remediation.md
"""
from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timezone
import json
import os
import random
import shutil
import signal
import subprocess
import sys
import time
from types import SimpleNamespace
import zlib

import anyio
import httpx
import httpx2
import pytest

import exa_provider as exa
from search_merge import url_key
from search_providers import DeepSeekSearchAdapter, ParallelKeylessAdapter, SearchProviderError
import search_router
from search_router import (
    MAX_ENVELOPE_CHARS,
    NEW_PROVIDERS,
    PROVIDER_CONCURRENCY,
    SearchConfig,
    SearchRouter,
    capabilities_for,
    reset_breakers,
)
from search_usage import ReservationRequest, SearchUsageLedger
import server
from test_oauth import (  # noqa: F401
    CLIENT, META, apps, config, password_hash, rpc_response, tokens, tools_list,
)
from test_search_router import OWNER_A, StubAdapter

CAPS = capabilities_for(SearchConfig())
DEEPSEEK = [ReservationRequest("deepseek", 10, 50, 1000, 750)]
LIMIT = 750_000


@pytest.fixture(autouse=True)
def _clean_breakers():
    reset_breakers()
    yield
    reset_breakers()


def make_router(tmp_path, adapters, *, exa_rows=None, **changes):
    cfg = SearchConfig(multi_enabled=True, aggregation_enabled=True, deepseek_key="K",
                       grants=frozenset((p, OWNER_A) for p in NEW_PROVIDERS),
                       usage_database=str(tmp_path / "usage.sqlite3"), **changes)
    ledger = SearchUsageLedger(cfg.usage_database)
    ledger.unlock("deepseek", month_count=0)
    extra = {}
    if exa_rows is not None:
        async def search(request, *, deep=False):
            return exa.envelope("exa_direct", [exa.page(r, "exa_direct") for r in exa_rows])
        direct = SimpleNamespace(name="exa_direct", filter_capable=True, search=search)
        extra = {"exa_config": exa.Config(key="k"),
                 "exa_router_factory": lambda c: exa.ExaRouter(c, None, direct=direct)}
    return SearchRouter(cfg, adapters=adapters, ledger=ledger, **extra)


def multi(router, providers, request=None, **kwargs):
    return router.search_multi(request or exa.SearchRequest("q"), providers, identity=OWNER_A, **kwargs)


def deepseek(rows):
    return DeepSeekSearchAdapter("K", caps=CAPS["deepseek"], transport=httpx.MockTransport(
        lambda r: httpx.Response(200, content=json.dumps({"results": rows}).encode())))  # ASCII escapes, as on the wire


def row(url="https://example.org/t", **changes):
    return {"url": url, "title": "T", "text": "x", "text_kind": "excerpt", "published_at": None, **changes}


def tavily(rows=None):
    return StubAdapter("tavily_keyless", CAPS["tavily_keyless"], lambda r, t: rows or [row()])


# --- confirmed guarantees -------------------------------------------------


@pytest.mark.parametrize("tool", ["web_search", "web_search_multi"])
@pytest.mark.parametrize("client", ["lan", "legacy", "oauth_without_grant", "oauth_with_grant"])
def test_new_providers_reachable_only_with_granted_oauth_identity(apps, monkeypatch, tmp_path, client, tool):
    """K2: every flag on and Exa failing; spoofed identity fields change nothing."""
    lan, public, _ = apps
    owner = OWNER_A if client == "oauth_with_grant" else "0" * 64
    for name, value in {"SEARCH_MULTI_ENABLED": "true", "SEARCH_AGGREGATION_ENABLED": "true",
                        "SEARCH_AUTO_FALLBACKS": "tavily_keyless",
                        "SEARCH_PROVIDER_GRANTS": f"tavily_keyless:{owner}",
                        "SEARCH_USAGE_DATABASE": str(tmp_path / "u.sqlite3")}.items():
        monkeypatch.setenv(name, value)
    adapter = tavily()
    monkeypatch.setattr(SearchRouter, "_get_adapter", lambda self, provider: adapter)

    async def failing(request):
        raise exa.ExaError("EXA_UNAVAILABLE")
    monkeypatch.setattr(server, "_exa_router", lambda: SimpleNamespace(search=failing))

    http = lan if client == "lan" else public
    token = {"lan": None, "legacy": "test-only-legacy-token"}.get(client, "")
    if token == "":
        token = tokens(public, scope="mcp:read")["access_token"]
    _, headers = tools_list(http, token)
    arguments = {"query": "q", "identity": OWNER_A, "ck_owner": OWNER_A}
    if tool == "web_search_multi":
        arguments["providers"] = ["tavily_keyless"]
    http.post("/mcp", headers={**headers, "ck_owner": OWNER_A, "X-CK-Owner": OWNER_A},
              json={"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                    "params": {"name": tool, "arguments": arguments, "_meta": {"ck_owner": OWNER_A}}})
    assert adapter.calls == (1 if client == "oauth_with_grant" else 0)


def test_single_and_aggregate_calls_share_one_budget(tmp_path):
    adapter = StubAdapter("deepseek", CAPS["deepseek"], lambda r, t: [])
    router = make_router(tmp_path, {"deepseek": adapter, "tavily_keyless": tavily()}, deepseek_daily_limit=3)

    async def run():
        await asyncio.gather(*[multi(router, ["deepseek"] if i % 2 else ["deepseek", "tavily_keyless"])
                               for i in range(8)])
    asyncio.run(run())
    assert adapter.calls == 3


@pytest.mark.skipif(os.name == "nt", reason="needs SIGKILL")
def test_acknowledged_reservations_survive_sigkill(tmp_path):
    db = str(tmp_path / "usage.sqlite3")
    SearchUsageLedger(db).unlock("deepseek", month_count=0)
    code = ("import os,sys; from search_usage import *; l=SearchUsageLedger(sys.argv[1]); "
            "r=[ReservationRequest('deepseek',10**6,10**6,10**6,750)]\n"
            "while True:\n if l.reserve_sync(r,paid_monthly_limit_microusd=10**12)['deepseek'].allowed: os.write(1,b'.')")
    workers = [subprocess.Popen([sys.executable, "-c", code, db], stdout=subprocess.PIPE) for _ in range(2)]
    time.sleep(1)
    for worker in workers:
        worker.send_signal(signal.SIGKILL)
    acknowledged = sum(len(worker.communicate()[0]) for worker in workers)
    status = SearchUsageLedger(db).status()
    assert 0 < acknowledged <= status["usage"]["deepseek"][status["utc_periods"]["month"]]["count"]


def test_random_cancellation_leaks_no_slot_probe_task_or_reservation(tmp_path):
    async def run():
        rng = random.Random(7)

        async def work(request, timeout):
            await asyncio.sleep(rng.random() * 0.01)
            return [row()]
        adapters = {p: StubAdapter(p, CAPS[p], work) for p in NEW_PROVIDERS}
        router = make_router(tmp_path, adapters)
        router.caps_map = {k: replace(v, limits=(10**6,) * 3) for k, v in router.caps_map.items()}
        router.config = replace(router.config, paid_monthly_limit_microusd=10**12)

        async def one():
            providers = rng.sample(sorted(NEW_PROVIDERS), rng.choice([1, 2, 3]))
            with anyio.CancelScope() as scope:  # same mechanism as the MCP SDK
                asyncio.get_running_loop().call_later(rng.random() * 0.04, scope.cancel)
                await multi(router, providers)
        for _ in range(40):
            await asyncio.gather(*[one() for _ in range(4)])
        await asyncio.sleep(0.2)
        total, slots = search_router._get_semaphores()
        assert total._value == search_router.MULTI_CONCURRENCY
        assert {name: slot._value for name, slot in slots.items()} == PROVIDER_CONCURRENCY
        assert all(router._get_breaker(p)._probe is None for p in NEW_PROVIDERS)
        assert len(asyncio.all_tasks()) == 1
        status = router.ledger.status()
        month = status["utc_periods"]["month"]
        for name, adapter in adapters.items():
            assert adapter.calls <= status["usage"].get(name, {}).get(month, {"count": 0})["count"]
    asyncio.run(run())


def test_restored_older_ledger_is_not_detected_known_limit(tmp_path):
    """M4-02: documents the real behavior; protection after a restore is procedural (lock)."""
    db = tmp_path / "usage.sqlite3"
    now = [datetime(2026, 12, 10, 12, tzinfo=timezone.utc).timestamp()]
    ledger = SearchUsageLedger(db, wall_clock=lambda: now[0])

    def reserve():
        now[0] += 60
        return ledger.reserve_sync(DEEPSEEK, paid_monthly_limit_microusd=LIMIT)["deepseek"]

    def used():
        status = ledger.status()
        return status["usage"]["deepseek"][status["utc_periods"]["month"]]["count"]
    ledger.unlock("deepseek", month_count=0)
    assert all(reserve().allowed for _ in range(5))
    shutil.copy(db, tmp_path / "backup")
    assert all(reserve().allowed for _ in range(20)) and used() == 25
    shutil.copy(tmp_path / "backup", db)
    assert used() == 5 and reserve().allowed  # 20 real dispatches are forgotten, still unlocked
    ledger.lock("deepseek")  # the procedural control works
    assert reserve().reason == "provider_locked"


# --- fixed findings -------------------------------------------------------------


class ParallelServer(httpx2.AsyncBaseTransport):
    """In-memory MCP server; ``call`` answers tools/call, ``delete`` the session end."""

    def __init__(self, call, delete=None):
        self.call, self.delete = call, delete

    async def handle_async_request(self, request):
        body = b"".join([chunk async for chunk in request.stream])
        message = json.loads(body) if body else {}
        headers = {"content-type": "application/json", "mcp-session-id": "s1"}

        def answer(result):
            return httpx2.Response(200, headers=headers, stream=Chunks(
                json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}).encode()))
        if request.method == "DELETE":
            if self.delete:
                await self.delete()
            return httpx2.Response(200, headers=headers, stream=Chunks(b""))
        if request.method == "GET":
            return httpx2.Response(405, headers=headers, stream=Chunks(b""))
        method = message.get("method")
        if method == "initialize":
            return answer({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                           "serverInfo": {"name": "synthetic", "version": "1"}})
        if method == "tools/list":
            return answer({"tools": [{"name": "web_search", "inputSchema": {"type": "object"}}]})
        if method == "tools/call":
            return self.call(message, headers)
        return httpx2.Response(202, headers=headers, stream=Chunks(b""))


class Chunks(httpx2.AsyncByteStream):
    def __init__(self, *chunks, forever=False):
        self.chunks, self.forever = chunks, forever

    async def __aiter__(self):
        for chunk in self.chunks:
            yield chunk
        while self.forever:
            await asyncio.sleep(0.05)
            yield b":\n\n"


def parallel(call, *, delete=None, timeout=2.0):
    adapter = ParallelKeylessAdapter(caps=CAPS["parallel_keyless"], transport=ParallelServer(call, delete))

    async def run():
        return await asyncio.wait_for(adapter.search(exa.SearchRequest("q"), timeout), timeout)
    return asyncio.run(run())


# M4-01, fixed: byte limit counts compressed bytes, decoded size is unbounded
def test_parallel_limit_applies_to_decoded_bytes():
    def call(message, headers):
        text = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {
            "content": [], "isError": False,
            "structuredContent": {"results": [{"url": "https://example.org/a", "excerpts": ["x"]}]}}}).encode()
        packer = zlib.compressobj(9, wbits=31)
        packed = packer.compress(text[:-1] + b" " * (8 * exa.MAX_RESPONSE_BYTES) + b"}") + packer.flush()
        assert len(packed) < 32_768
        return httpx2.Response(200, headers={**headers, "content-encoding": "gzip"}, stream=Chunks(packed))
    with pytest.raises(SearchProviderError) as caught:
        parallel(call)
    assert caught.value.reason == "response_size_limit"


# M4-03, fixed: unlock overwrites a higher local count
def test_unlock_never_lowers_recorded_usage(tmp_path):
    ledger = SearchUsageLedger(tmp_path / "u.sqlite3")
    ledger.unlock("deepseek", month_count=0)
    for _ in range(3):
        assert ledger.reserve_sync(DEEPSEEK, paid_monthly_limit_microusd=LIMIT)["deepseek"].allowed
    ledger.unlock("deepseek", month_count=1)
    status = ledger.status()
    assert status["usage"]["deepseek"][status["utc_periods"]["month"]]["count"] == 3


# M4-04, fixed: an out-of-range provider date raises OverflowError
@pytest.mark.parametrize("providers", [["deepseek"], ["deepseek", "tavily_keyless"]])
def test_bad_provider_date_is_contained_and_reported(tmp_path, providers):
    rows = [{"url": "https://example.org/1", "date": "2026-12-01"},
            {"url": "https://example.org/2", "date": "0001-01-01T00:00:00+08:00"}]
    router = make_router(tmp_path, {"deepseek": deepseek(rows), "tavily_keyless": tavily()})
    result = asyncio.run(multi(router, providers))
    attempts = result.get("attempts") or result["error"]["attempts"]
    assert [a["provider"] for a in attempts] == providers
    assert attempts[0]["reserved_cost_usd"] == 0.00075


# M4-04, fixed: one malformed Exa URL aborts the whole aggregation
def test_bad_exa_url_does_not_discard_other_providers(tmp_path):
    router = make_router(tmp_path, {"deepseek": deepseek([{"url": "https://example.org/1"}])},
                         exa_rows=[{"url": "http://[bad/x"}])
    result = asyncio.run(multi(router, ["exa_direct", "deepseek"]))
    assert "https://example.org/1" in [r["url"] for r in result["results"]]


# M4-04, fixed: deeply nested JSON text raises RecursionError
def test_deeply_nested_parallel_json_is_an_invalid_response():
    async def caller(tool, arguments, timeout):
        return SimpleNamespace(isError=False, structuredContent=None,
                               content=[SimpleNamespace(text='{"results":' + "[" * 900_000)])
    adapter = ParallelKeylessAdapter(caps=CAPS["parallel_keyless"], mcp_caller=caller)
    with pytest.raises(SearchProviderError):
        asyncio.run(adapter.search(exa.SearchRequest("q"), 5))


# M4-05, fixed: a lone surrogate leaves the client without any response
def test_lone_surrogate_from_provider_still_yields_a_response(tmp_path):
    router = make_router(tmp_path, {"deepseek": deepseek([{"url": "https://example.org/1", "title": "cut \ud83d"}])})
    result = asyncio.run(multi(router, ["deepseek"]))
    json.dumps(result, ensure_ascii=False).encode("utf-8")


# M4-06, fixed: Exa rows skip the http(s) URL validation of the new tool
@pytest.mark.parametrize("url", ["javascript:alert(1)", "https://user:pw@example.org/", "https://example.org/" + "a" * 3000])
def test_unusable_exa_urls_are_dropped(tmp_path, url):
    router = make_router(tmp_path, {}, exa_rows=[{"url": url}, {"url": "https://example.org/ok"}])
    result = asyncio.run(multi(router, ["exa_direct"]))
    assert [r["url"] for r in result["results"]] == ["https://example.org/ok"]


# M4-07, fixed: auto fallback ignores the provider slot
def test_auto_fallback_respects_provider_concurrency(tmp_path):
    active = peak = 0

    async def slow(request, timeout):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.05)
        active -= 1
        return []
    router = make_router(tmp_path, {"tavily_keyless": StubAdapter("tavily_keyless", CAPS["tavily_keyless"], slow)},
                         auto_fallbacks=("tavily_keyless",))

    async def one():
        error = exa.ExaError("EXA_UNAVAILABLE")
        error.attempts = []
        await router.maybe_auto_fallback(error, exa.SearchRequest("q"), identity=OWNER_A, deadline=exa.Deadline(50))

    async def run():
        await asyncio.gather(*[one() for _ in range(4)])
    asyncio.run(run())
    assert peak == PROVIDER_CONCURRENCY["tavily_keyless"]


# M4-08, fixed: the SDK hides the HTTP status, so 429 and 401 become UNAVAILABLE
@pytest.mark.parametrize("status, code", [(429, "SEARCH_PROVIDER_RATE_LIMITED"), (401, "SEARCH_PROVIDER_AUTH_ERROR")])
def test_parallel_http_status_is_classified(status, code):
    with pytest.raises(SearchProviderError) as caught:
        parallel(lambda m, h: httpx2.Response(status, headers={"retry-after": "77"}, stream=Chunks(b"")))
    assert caught.value.code == code


# M4-09, fixed: session DELETE runs after the attempt timeout
def test_parallel_timeout_is_not_extended_by_session_end():
    started = time.monotonic()
    with pytest.raises((TimeoutError, SearchProviderError)):
        parallel(lambda m, h: httpx2.Response(200, headers={**h, "content-type": "text/event-stream"},
                                              stream=Chunks(b":\n\n", forever=True)),
                 delete=lambda: asyncio.sleep(2), timeout=0.5)
    assert time.monotonic() - started < 1.5


# M4-10, fixed: waiting for the ledger is not bounded by the total deadline
def test_slow_ledger_does_not_exceed_total_deadline(tmp_path):
    router = make_router(tmp_path, {"deepseek": StubAdapter("deepseek", CAPS["deepseek"], lambda r, t: [])})
    original = router.ledger.reserve_sync

    def slow(*args, **kwargs):
        time.sleep(9)
        return original(*args, **kwargs)
    router.ledger.reserve_sync = slow

    async def run():
        started = time.monotonic()
        await multi(router, ["deepseek"], deadline=exa.Deadline(7.2))
        return time.monotonic() - started
    assert asyncio.run(run()) < 8.2


# M4-11, fixed: only texts are trimmed, URLs, titles and sources are not bounded
def test_envelope_limit_holds_for_long_urls(tmp_path):
    rows = [row(f"https://example.org/{i}/" + "p" * 2000, title="n" * 500, text="t" * 1500) for i in range(20)]
    router = make_router(tmp_path, {
        "deepseek": StubAdapter("deepseek", CAPS["deepseek"], lambda r, t: list(rows)), "tavily_keyless": tavily(rows)})
    result = asyncio.run(multi(router, ["deepseek", "tavily_keyless"], exa.SearchRequest("q", 20)))
    assert len(json.dumps(result, ensure_ascii=False)) <= MAX_ENVELOPE_CHARS


# M4-12, fixed: non-UTF-8 query values collapse to the same key
def test_url_key_keeps_distinct_latin1_queries_apart():
    assert url_key("https://example.org/s?q=%E4") != url_key("https://example.org/s?q=%F6")


# M4-13, fixed: no CLI way back after a corrected forward clock jump
def test_unlock_recovers_from_forward_clock_jump(tmp_path):
    now = [datetime(2026, 12, 10, 12, tzinfo=timezone.utc).timestamp()]
    ledger = SearchUsageLedger(tmp_path / "u.sqlite3", wall_clock=lambda: now[0])
    ledger.unlock("deepseek", month_count=0)
    now[0] += 400 * 86400
    assert ledger.reserve_sync(DEEPSEEK, paid_monthly_limit_microusd=LIMIT)["deepseek"].allowed
    now[0] -= 400 * 86400
    ledger.unlock("deepseek", month_count=1)
    assert ledger.reserve_sync(DEEPSEEK, paid_monthly_limit_microusd=LIMIT)["deepseek"].allowed


# M4-14, fixed: a non-UTF-8 key file raises instead of disabling only DeepSeek
def test_unreadable_key_file_disables_only_deepseek(tmp_path, monkeypatch):
    key = tmp_path / "key"
    key.write_bytes(b"\xff\xfe\x00")
    monkeypatch.setenv("DEEPSEEK_SEARCH_API_KEY_FILE", str(key))
    assert SearchConfig.from_env().deepseek_key == ""


# --- M4.1 additions -------------------------------------------------------


def mcp_result(message, results, padding=0):
    return json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {
        "content": [], "isError": False, "structuredContent": {"results": results}}}).encode()[:-1] + b" " * padding + b"}"


@pytest.mark.parametrize("encoding, wbits", [("gzip", 31), ("deflate", 15), (None, None)])
def test_permitted_parallel_answers_still_work(encoding, wbits):
    """Just below the limit, compressed or not, split into small wire chunks."""
    def call(message, headers):
        body = mcp_result(message, [{"url": "https://example.org/a", "excerpts": ["Gr\u00fc\u00dfe \U0001f600"]}],
                          padding=exa.MAX_RESPONSE_BYTES - 2000)
        if encoding:
            packer = zlib.compressobj(9, wbits=wbits)
            body = packer.compress(body) + packer.flush()
            headers = {**headers, "content-encoding": encoding, "content-length": str(len(body))}
        return httpx2.Response(200, headers=headers, stream=Chunks(
            *[body[i:i + 997] for i in range(0, len(body), 997)]))
    assert parallel(call, timeout=10)[0]["text"] == "Gr\u00fc\u00dfe \U0001f600"


@pytest.mark.parametrize("encoding", ["br", "zstd", "gzip, gzip"])
def test_unsupported_encoding_is_refused_and_classified(encoding):
    with pytest.raises(SearchProviderError) as caught:
        parallel(lambda m, h: httpx2.Response(200, headers={**h, "content-encoding": encoding}, stream=Chunks(b"x")))
    assert (caught.value.code, caught.value.reason) == ("SEARCH_PROVIDER_INVALID_RESPONSE", "unsupported_encoding")


def test_corrupt_gzip_and_oversized_sse_are_invalid_responses():
    def corrupt(message, headers):
        return httpx2.Response(200, headers={**headers, "content-encoding": "gzip"}, stream=Chunks(b"no gzip"))

    def sse(message, headers):
        return httpx2.Response(200, headers={**headers, "content-type": "text/event-stream"},
                               stream=Chunks(*[b": " + b"x" * 100_000 + b"\n\n"] * 40))
    for call, reason in ((corrupt, "invalid_encoding"), (sse, "response_size_limit")):
        with pytest.raises(SearchProviderError) as caught:
            parallel(call)
        assert (caught.value.code, caught.value.reason) == ("SEARCH_PROVIDER_INVALID_RESPONSE", reason)


def test_parallel_reconnect_loop_is_capped():
    server_side = ParallelServer(lambda m, h: httpx2.Response(
        200, headers={**h, "content-type": "text/event-stream"}, stream=Chunks(b"id: 1\nretry: 0\ndata: \n\n")))
    seen, original = [], server_side.handle_async_request

    async def counting(request):
        seen.append(request.method)
        if request.method == "GET":
            return httpx2.Response(200, headers={"content-type": "text/event-stream"},
                                   stream=Chunks(b"id: 2\nretry: 0\ndata: \n\n"))
        return await original(request)
    server_side.handle_async_request = counting
    adapter = ParallelKeylessAdapter(caps=CAPS["parallel_keyless"], transport=server_side)
    with pytest.raises(SearchProviderError):
        asyncio.run(asyncio.wait_for(adapter.search(exa.SearchRequest("q"), 3), 3))
    assert len(seen) <= 12


@pytest.mark.skipif(os.name == "nt", reason="needs the resource module")
def test_compressed_bomb_keeps_memory_flat():
    """M4 measured 473 MiB for the same 204 KB body."""
    code = """
import asyncio, resource, sys, zlib
sys.path.insert(0, "tests")
import httpx2
from test_search_m4_review import *
def call(message, headers):
    body, packer = mcp_result(message, [{"url": "https://example.org/a"}]), zlib.compressobj(9, wbits=31)
    packed = packer.compress(body[:-1]) + b"".join(packer.compress(b" " * 2**20) for _ in range(200))
    packed += packer.compress(b"}") + packer.flush()
    return httpx2.Response(200, headers={**headers, "content-encoding": "gzip"}, stream=Chunks(packed))
before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
try:
    parallel(call, timeout=20)
except SearchProviderError as error:
    assert error.reason == "response_size_limit"
    print((resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) // 1024)
"""
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr[-500:]
    assert int(done.stdout) < 32


def test_all_invalid_rows_are_an_error_but_an_empty_list_is_success(tmp_path):
    for rows, expected in (([{"url": "javascript:alert(1)"}], "SEARCH_PROVIDER_INVALID_RESPONSE"), ([], None)):
        reset_breakers()
        for provider, router in (("exa_direct", make_router(tmp_path, {}, exa_rows=rows)),
                                 ("deepseek", make_router(tmp_path, {"deepseek": deepseek(rows)}))):
            result = asyncio.run(multi(router, [provider]))
            assert result.get("error", {}).get("code") == expected, provider
            if expected is None:
                assert result["results"] == [] and result["partial"] is False


def test_bad_date_stays_filtered_and_keeps_valid_exa_rows(tmp_path):
    router = make_router(tmp_path, {}, exa_rows=[
        {"url": "https://example.org/ok", "publishedDate": "2026-12-05T00:00:00.000Z"},
        {"url": "https://example.org/bad", "publishedDate": "0001-01-01T00:00:00+08:00"}])
    result = asyncio.run(multi(router, ["exa_direct"], exa.SearchRequest(
        "q", start_published_date="2026-12-01T00:00:00.000Z")))
    assert [r["url"] for r in result["results"]] == ["https://example.org/ok"]
    assert result["attempts"][0]["dropped"] == {"undated": 1}


@pytest.mark.parametrize("providers", [["deepseek"], ["deepseek", "tavily_keyless"]])
def test_unexpected_adapter_failure_keeps_status_and_cost(tmp_path, providers):
    def broken(request, timeout):
        raise KeyError("canary-secret")
    router = make_router(tmp_path, {"deepseek": StubAdapter("deepseek", CAPS["deepseek"], broken),
                                    "tavily_keyless": tavily()})
    result = asyncio.run(multi(router, providers))
    attempt = (result.get("attempts") or result["error"]["attempts"])[0]
    assert attempt["code"] == "SEARCH_PROVIDER_INVALID_RESPONSE" and attempt["reserved_cost_usd"] == 0.00075
    assert "canary-secret" not in json.dumps(result)
    if len(providers) == 2:
        assert result["partial"] is True and result["results"]


def test_calendar_edge_dates_do_not_raise(tmp_path):
    router = make_router(tmp_path, {"deepseek": deepseek([{"url": "https://example.org/1", "date": "2026-12-01"}])})
    result = asyncio.run(multi(router, ["deepseek"], exa.SearchRequest(
        "q", start_published_date="0001-01-01T00:00:00.000Z", end_published_date="9999-12-31T00:00:00.000Z")))
    assert len(result["results"]) == 1


@pytest.mark.parametrize("structured", [True, False])
def test_existing_web_search_replaces_only_lone_surrogates(monkeypatch, structured):
    async def search(request):
        return exa.envelope("exa_direct", [exa.page({"url": "https://example.org/1", "title": "cut \ud83d",
                                                     "text": "whole \U0001f600"}, "exa_direct")])
    monkeypatch.setattr(server, "_exa_router", lambda: SimpleNamespace(search=search))
    answer = asyncio.run(server.web_search("q", structured=structured))
    answer.encode("utf-8")
    assert "cut \ufffd" in answer and "whole \U0001f600" in answer


def test_web_fetch_replaces_only_lone_surrogates(monkeypatch):
    async def contents(urls):
        return exa.envelope("exa_direct", [exa.page({"url": urls[0], "title": "cut \ud83d",
                                                     "text": "body \udc00 whole \U0001f600"}, "exa_direct")])
    monkeypatch.setattr(server, "_exa_router", lambda: SimpleNamespace(contents=contents))
    answer = asyncio.run(server.web_fetch("https://example.org/1"))
    assert answer and answer.encode("utf-8")
    assert "cut \ufffd" in answer and "body \ufffd whole \U0001f600" in answer


def test_web_deep_search_replaces_only_lone_surrogates(monkeypatch):
    async def search(request, deep=False):
        assert deep is True
        env = exa.envelope("exa_direct", [exa.page({"url": "https://example.org/1", "title": "cut \ud83d",
                                                    "text": "whole \U0001f600"}, "exa_direct")])
        env["synthesis"] = "summary \ud800 end"
        return env
    monkeypatch.setattr(server, "_exa_router", lambda: SimpleNamespace(search=search))
    answer = asyncio.run(server.web_deep_search("q"))
    assert answer and answer.encode("utf-8")
    parsed = json.loads(answer)
    assert parsed["synthesis"] == "summary \ufffd end"
    assert parsed["results"][0]["title"] == "cut \ufffd"
    assert parsed["results"][0]["text"] == "whole \U0001f600"


def test_web_search_and_fetch_replaces_only_lone_surrogates(monkeypatch):
    async def search_and_fetch(query, num_results, fetch_top):
        return exa.envelope("exa_direct", [exa.page({"url": "https://example.org/1", "title": "cut \ud83d",
                                                     "text": "page \udfff whole \U0001f600"}, "exa_direct")])
    monkeypatch.setattr(server, "_exa_router", lambda: SimpleNamespace(search_and_fetch=search_and_fetch))
    answer = asyncio.run(server.web_search_and_fetch("q"))
    assert answer and answer.encode("utf-8")
    parsed = json.loads(answer)
    assert parsed["results"][0]["title"] == "cut \ufffd"
    assert parsed["results"][0]["text"] == "page \ufffd whole \U0001f600"


def test_text_limits_never_split_an_emoji(tmp_path):
    router = make_router(tmp_path, {"deepseek": deepseek([
        {"url": "https://example.org/1", "title": "\U0001f600" * 600, "summary": "a" + "\U0001f600" * 1600},
        {"url": "https://example.org/\ud83d", "title": "unusable URL"}])})
    result = asyncio.run(multi(router, ["deepseek"]))
    json.dumps(result, ensure_ascii=False).encode("utf-8")
    assert [len(r["title"]) for r in result["results"]] == [500]
    assert result["results"][0]["text"] == "a" + "\U0001f600" * 1499


def test_dropped_rows_are_reported_and_small_answers_stay_unchanged(tmp_path):
    rows = [row(f"https://example.org/{i}/" + "p" * 2000) for i in range(20)]
    names = ["deepseek", "tavily_keyless"]
    adapters = {"deepseek": StubAdapter("deepseek", CAPS["deepseek"], lambda r, t: list(rows)), "tavily_keyless": tavily(rows)}
    large = asyncio.run(multi(make_router(tmp_path, adapters), names, exa.SearchRequest("q", 20)))
    assert large["results_omitted"] + len(large["results"]) == 20 and large["results"]
    small = asyncio.run(multi(make_router(tmp_path, {"deepseek": deepseek([{"url": "https://example.org/1"}])}), ["deepseek"]))
    assert "results_omitted" not in small


def test_ledger_timeout_refuses_dispatch_and_keeps_late_reservation(tmp_path):
    adapter = StubAdapter("deepseek", CAPS["deepseek"], lambda r, t: [])
    router = make_router(tmp_path, {"deepseek": adapter})
    original = router.ledger.reserve_sync

    def slow(*args, **kwargs):
        time.sleep(0.3)
        return original(*args, **kwargs)
    router.ledger.reserve_sync = slow

    async def run():
        return await router.ledger.reserve(DEEPSEEK, paid_monthly_limit_microusd=LIMIT, timeout=0.05)
    decision = asyncio.run(run())["deepseek"]  # asyncio.run waits for the worker thread
    assert not decision.allowed and decision.reason == "ledger_timeout"
    status = router.ledger.status()
    assert status["usage"]["deepseek"][status["utc_periods"]["month"]]["count"] == 1


def test_url_key_keeps_raw_values_and_still_drops_tracking():
    assert url_key("https://example.org/a//") != url_key("https://example.org/a")
    assert url_key("https://example.org/a/") == url_key("https://example.org/a")
    assert url_key("https://example.org/?utm_source=x&id=1&%67clid=2") == url_key("https://example.org/?id=1")
    assert url_key("https://example.org/?utm_source=x") == url_key("https://example.org/")
