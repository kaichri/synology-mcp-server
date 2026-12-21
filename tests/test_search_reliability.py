"""WP2: filter contract, total deadline, error classes and the Direct breaker.

Only synthetic provider answers, local fakes and controlled clocks are used.
"""
import asyncio
from datetime import datetime, timezone
import json

import httpx
import pytest

import exa_provider as exa
import server

KEY = "test-only-exa-key-not-a-secret"


def run(awaitable):
    return asyncio.run(awaitable)


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class Timed:
    """Fake wait_for: provider fakes advance the controlled clock instead of sleeping."""
    def __init__(self, clock, monkeypatch):
        self.clock = clock
        self.timeouts = []
        real = asyncio.wait_for

        async def wait_for(awaitable, timeout):
            self.timeouts.append(timeout)
            self.current = timeout
            return await real(awaitable, None)
        monkeypatch.setattr(exa.asyncio, "wait_for", wait_for)

    async def spend(self, seconds, outcome=None):
        if seconds > self.current:
            self.clock.advance(self.current)
            raise TimeoutError()
        self.clock.advance(seconds)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def row(url, published=None):
    return exa.page({"url": url, "title": "T", "text": "x", **({"publishedDate": published} if published else {})},
                    "exa_direct")


class Provider:
    """Search/contents fake whose behaviour is a list of (seconds, outcome) steps."""
    name = "fake"

    def __init__(self, timed=None, steps=(), results=None):
        self.timed = timed
        self.steps = list(steps)
        self.results = results if results is not None else [row("https://example.org/a")]
        self.calls = 0

    async def _step(self, urls=None):
        self.calls += 1
        seconds, outcome = self.steps.pop(0) if self.steps else (0, None)
        if self.timed is not None:
            await self.timed.spend(seconds, outcome)
        elif isinstance(outcome, BaseException):
            raise outcome
        if urls is not None:
            return exa.envelope(self.name, [exa.page({"url": u, "text": "c"}, self.name, u) for u in urls])
        return exa.envelope(self.name, [dict(r) for r in self.results])

    async def search(self, request, *, deep=False):
        return await self._step()

    async def contents(self, urls):
        return await self._step(urls)


def make_router(direct, remote, *, clock=None, mode="auto", breaker=None):
    clock = clock or Clock()
    return exa.ExaRouter(exa.Config(KEY, mode, 100, 10), remote, direct=direct,
                         circuit=breaker or exa.CircuitBreaker(clock), clock=clock)


# ---------------------------------------------------------------- filter contract

@pytest.mark.parametrize("url,domains,expected", [
    ("https://example.org/a", ["example.org"], True),
    ("https://docs.example.org/a", ["example.org"], True),          # label boundary subdomain
    ("https://badexample.org/a", ["example.org"], False),           # no label boundary
    ("https://example.org.evil.test/a", ["example.org"], False),
    ("https://EXAMPLE.org./a", ["Example.ORG"], True),               # case and trailing dot
    ("https://example.org:8443/a", ["example.org"], True),          # port is not part of the host
    ("https://example.org/a", ["*.example.org"], True),             # wildcard apex: undocumented, kept
    ("https://a.b.example.org/a", ["*.example.org"], True),
    ("https://example.org/docs/x", ["example.org/docs"], True),
    ("https://example.org/Docs-old/x", ["example.org/docs"], True),  # permissive prefix
    ("https://example.org/blog/x", ["example.org/docs"], False),
    ("https://xn--bcher-kva.example/a", ["bücher.example"], True),   # IDNA canonical form
    ("https://bücher.example/a", ["xn--bcher-kva.example"], True),
    ("https://192.0.2.1/a", ["192.0.2.1"], True),
    ("https://1.192.0.2.1/a", ["192.0.2.1"], False),               # IP literals match exactly
    ("ftp://example.org/a", ["example.org"], None),
    ("https://user:pw@example.org/a", ["example.org"], None),
    ("https://exa mple.org/a", ["example.org"], None),
    ("https://example.org/\x07", ["example.org"], None),
    ("/relative/path", ["example.org"], None),
    (None, ["example.org"], None),
])
def test_domain_predicate(url, domains, expected):
    assert exa.domain_matches(url, domains) is expected


@pytest.mark.parametrize("value,expected", [
    ("2026-03-29", ("2026-03-29T00:00:00+00:00", "2026-03-29T23:59:59.999999+00:00")),
    ("2026-03-29T00:00:00.000Z", ("2026-03-29T00:00:00+00:00", "2026-03-29T23:59:59.999999+00:00")),
    ("2026-03-29T10:15:00Z", ("2026-03-29T10:15:00+00:00", "2026-03-29T10:15:00+00:00")),
    ("2026-03-01T05:00:00+14:00", ("2026-02-28T15:00:00+00:00", "2026-02-28T15:00:00+00:00")),
    ("2026-02-28T20:00:00-12:00", ("2026-03-01T08:00:00+00:00", "2026-03-01T08:00:00+00:00")),
    ("2024-02-29", ("2024-02-29T00:00:00+00:00", "2024-02-29T23:59:59.999999+00:00")),
    ("2026-02-29", None),               # not a leap year
    ("2026-03-29T10:15:00", None),      # no offset: zone unknown
    ("yesterday", None), ("", None), (None, None), (20260329, None),
])
def test_published_window(value, expected):
    window = exa.published_window(value)
    assert (None if window is None else tuple(w.isoformat() for w in window)) == expected


def request(**filters):
    return exa.SearchRequest("q", 10, **filters)


DATED = {"start_published_date": "2026-03-01T00:00:00.000Z", "end_published_date": "2026-03-31T00:00:00.000Z"}


@pytest.mark.parametrize("published,kept", [
    ("2026-03-01T00:00:00.000Z", True),    # lower bound instant
    ("2026-02-28T23:59:59Z", False),
    ("2026-02-28", False),                 # whole day before the bound
    ("2026-03-31T00:00:00.000Z", True),    # upper bound instant: inclusivity undocumented, kept
    ("2026-03-31", True),                  # day-precision value on the bound day
    ("2026-03-31T00:00:01Z", False),
    ("2026-03-31T09:00:00+10:00", True),   # 2026-03-30T23:00Z
    ("2026-04-01T08:00:00+10:00", False),  # 2026-03-31T22:00Z
])
def test_date_range_bounds(published, kept):
    result = exa.enforce_filters(exa.envelope("exa_direct", [row("https://a.example/1", published),
                                                             row("https://a.example/2", "2026-03-15")]),
                                 request(**DATED))
    assert len(result["results"]) == (2 if kept else 1)


def test_freshness_bounds_with_month_end_and_leap_day():
    march_end = datetime(2024, 3, 31, 8, 0, tzinfo=timezone.utc)
    assert server._freshness_start_date("month", march_end) == "2024-02-29T08:00:00Z"
    assert server._freshness_start_date("month", datetime(2026, 3, 31, 8, 0, tzinfo=timezone.utc)) \
        == "2026-02-28T08:00:00Z"
    start = server._freshness_start_date("month", march_end)
    result = exa.enforce_filters(exa.envelope("exa_direct", [
        row("https://a.example/1", "2024-02-29T07:59:59Z"),   # one second too old
        row("https://a.example/2", "2024-02-29"),             # day precision overlaps the start
        row("https://a.example/3", "2024-03-30T12:00:00Z"),
    ]), request(start_published_date=start))
    assert [r["url"] for r in result["results"]] == ["https://a.example/2", "https://a.example/3"]


def test_missing_and_invalid_dates_stay_native_only_and_are_counted():
    result = exa.enforce_filters(exa.envelope("exa_direct", [
        row("https://a.example/1"), row("https://a.example/2", "not a date"),
        row("https://a.example/3", "2026-03-10T10:00:00"), row("https://a.example/4", "2026-03-10"),
    ]), request(**DATED))
    assert len(result["results"]) == 4
    assert result["filter_validation"] == {
        "enforcement": "provider_native", "local_checks": ["published_date"], "received": 4,
        "returned": 4, "dropped": {}, "unverified_published_date": 3}


def test_dropped_rows_are_reported_and_genuine_empty_stays_empty():
    mixed = exa.enforce_filters(exa.envelope("exa_direct", [
        row("https://example.org/a", "2026-03-10"), row("https://badexample.org/a", "2026-03-10"),
        row("javascript:alert(1)", "2026-03-10"), row("https://example.org/b", "2025-01-01"),
    ]), request(include_domains=("example.org",), **DATED))
    assert [r["url"] for r in mixed["results"]] == ["https://example.org/a"]
    assert mixed["filter_validation"]["dropped"] == {"domain_mismatch": 1, "invalid_url": 1,
                                                     "outside_date_range": 1}
    assert mixed["filter_validation"]["local_checks"] == ["domain", "published_date"]

    empty = exa.enforce_filters(exa.envelope("exa_direct", []), request(include_domains=("example.org",)))
    assert empty["results"] == [] and "filter_validation" not in empty

    clean = exa.enforce_filters(exa.envelope("exa_direct", [row("https://example.org/a", "2026-03-10")]),
                                request(include_domains=("example.org",), **DATED))
    assert "filter_validation" not in clean


def test_fully_dropped_list_is_an_explicit_error_not_an_empty_result():
    with pytest.raises(exa.ExaError) as caught:
        exa.enforce_filters(exa.envelope("exa_direct", [row("https://other.example/a")]),
                            request(include_domains=("example.org",)))
    error = caught.value.as_dict()
    assert error["code"] == "SEARCH_FILTER_UNVERIFIABLE" and error["configuration_error"] is False
    assert error["attempts"] == [{"provider": "exa_direct", "outcome": "filtered_out",
                                  "received": 1, "dropped": {"domain_mismatch": 1}}]


def test_unfiltered_results_are_never_touched():
    original = exa.envelope("exa_direct", [row("not a url")])
    assert exa.enforce_filters(original, request()) is original
    assert original["results"][0]["url"] == "not a url"


def test_filtered_violation_never_falls_back_to_an_unfiltered_provider():
    remote = Provider()
    direct = Provider(results=[row("https://other.example/a")])
    with pytest.raises(exa.ExaError) as caught:
        run(make_router(direct, remote).search(request(include_domains=("example.org",))))
    assert caught.value.code == "SEARCH_FILTER_UNVERIFIABLE"
    assert remote.calls == 0


@pytest.mark.parametrize("error", [exa.ExaError("EXA_TIMEOUT"), exa.ExaError("EXA_RATE_LIMITED"),
                                   exa.ExaError("EXA_AUTH_ERROR"), exa.ExaError("EXA_UNAVAILABLE")])
def test_filtered_requests_never_reach_remote(error):
    remote = Provider()
    with pytest.raises(exa.ExaError):
        run(make_router(Provider(steps=[(0, error)]), remote).search(request(**DATED)))
    with pytest.raises(exa.ExaError, match="EXA_INVALID_REQUEST"):
        run(make_router(Provider(), remote, mode="remote_mcp").search(request(**DATED)))
    assert remote.calls == 0


def test_direct_without_filter_capability_is_refused_before_sending():
    direct = Provider()
    direct.filter_capable = False
    with pytest.raises(exa.ExaError) as caught:
        run(make_router(direct, Provider()).search(request(**DATED)))
    assert caught.value.reason == "filters_unsupported" and direct.calls == 0


def test_web_search_echo_is_unchanged_and_validation_is_separate(monkeypatch):
    rows = {"results": [{"url": "https://river.example/a", "title": "A", "text": "x", "publishedDate": "2026-03-10"},
                        {"url": "https://elsewhere.example/b", "title": "B", "text": "y",
                         "publishedDate": "2026-03-10"}]}
    monkeypatch.setattr(exa, "shared_circuit", lambda _: exa.CircuitBreaker(clock=lambda: 0))
    monkeypatch.setenv("EXA_PROVIDER", "auto")
    monkeypatch.setenv("EXA_API_KEY", KEY)

    async def call(**arguments):
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=rows)),
                                     trust_env=False) as http:
            monkeypatch.setattr(exa, "_shared_http_client", lambda: http)
            return await server.web_search("q", **arguments)

    structured = json.loads(run(call(structured=True, domain_filter=["River.example"])))
    assert structured["filters"] == {"freshness": None, "date_after": None, "date_before": None,
                                     "domain_filter": ["River.example"], "start_published_date": None,
                                     "end_published_date": None}
    assert [r["url"] for r in structured["results"]] == ["https://river.example/a"]
    assert structured["filter_validation"]["dropped"] == {"domain_mismatch": 1}
    text = run(call(domain_filter=["river.example"]))
    assert "river.example/a" in text and "elsewhere" not in text


def test_web_search_public_error_and_empty_contract(monkeypatch):
    """The public string error is distinct from a genuine filtered empty result."""
    direct = Provider(results=[row("https://other.example/a")])
    direct.name = "exa_direct"
    remote = Provider()
    service = make_router(direct, remote)
    monkeypatch.setattr(server, "_exa_router", lambda: service)

    for structured in (False, True):
        payload = json.loads(run(server.web_search(
            "q", structured=structured, domain_filter=["example.org"])))
        error = payload["error"]
        assert error["code"] == "SEARCH_FILTER_UNVERIFIABLE"
        assert error["reason"] == "all_results_failed_filter_validation"
        assert error["configuration_error"] is False
        assert error["attempts"] == [{
            "provider": "exa_direct", "outcome": "filtered_out",
            "received": 1, "dropped": {"domain_mismatch": 1},
        }]
    assert remote.calls == 0

    direct.results = []
    empty = json.loads(run(server.web_search(
        "q", structured=True, domain_filter=["example.org"])))
    assert empty["results"] == []
    assert empty["filters"]["domain_filter"] == ["example.org"]
    assert "filter_validation" not in empty
    assert remote.calls == 0


# ---------------------------------------------------------------- deadline

def test_two_slow_exa_attempts_stay_within_the_total_budget(monkeypatch):
    clock = Clock()
    timed = Timed(clock, monkeypatch)
    direct, remote = Provider(timed, [(99, None)]), Provider(timed, [(99, None)])
    with pytest.raises(exa.ExaError) as caught:
        run(make_router(direct, remote, clock=clock).search(request()))
    assert timed.timeouts == [25, 23]
    assert clock.now == 48 <= exa.SEARCH_TOTAL_SECONDS
    attempts = caught.value.as_dict()["attempts"]
    assert [(a["provider"], a["code"], a["reason"]) for a in attempts] == [
        ("exa_direct", "EXA_TIMEOUT", None), ("exa_remote_mcp", "EXA_TIMEOUT", "deadline_exceeded")]


def test_fast_failure_leaves_remote_its_full_limit(monkeypatch):
    clock = Clock()
    timed = Timed(clock, monkeypatch)
    direct = Provider(timed, [(1, exa.ExaError("EXA_UNAVAILABLE", status=503))])
    result = run(make_router(direct, Provider(timed, [(3, None)]), clock=clock).search(request()))
    assert timed.timeouts == [25, 25] and result["fallbacks"][0]["code"] == "EXA_UNAVAILABLE"


def test_insufficient_remaining_time_skips_without_sending(monkeypatch):
    clock = Clock()
    timed = Timed(clock, monkeypatch)
    direct, remote = Provider(timed, [(99, None)]), Provider(timed)
    service = make_router(direct, remote, clock=clock)
    with pytest.raises(exa.ExaError) as caught:
        run(service.search(request(), deadline=exa.Deadline(30, clock=clock)))
    assert remote.calls == 0 and timed.timeouts == [25]
    assert caught.value.attempts[-1]["reason"] == "skipped_deadline"


def test_exhausted_deadline_skips_direct_without_touching_the_breaker():
    clock = Clock()

    class Spy(exa.CircuitBreaker):
        checks = 0

        def check(self):
            Spy.checks += 1
            return super().check()
    direct, remote = Provider(), Provider()
    service = make_router(direct, remote, clock=clock, breaker=Spy(clock))
    with pytest.raises(exa.ExaError) as caught:
        run(service.search(request(), deadline=exa.Deadline(6, clock=clock)))
    assert direct.calls == remote.calls == Spy.checks == 0
    assert [a["reason"] for a in caught.value.attempts] == ["skipped_deadline", "skipped_deadline"]


def test_deadline_budget_is_rechecked_after_waiting():
    clock = Clock()
    deadline = exa.Deadline(50, clock=clock)
    assert deadline.budget(15) == 15
    clock.advance(40)                      # e.g. a slot wait or a persistence step
    assert deadline.budget(15) == 8
    clock.advance(4)
    assert deadline.budget(15) is None     # 6 s left - 2 s reserve < 5 s minimum
    assert deadline.child(100).expires == deadline.expires


def test_pipeline_exhaustion_keeps_the_historical_reason(monkeypatch):
    clock = Clock()
    timed = Timed(clock, monkeypatch)
    direct = Provider(timed, [(99, None), (99, None)])          # Direct search and fetch time out
    remote = Provider(timed, [(20, None), (99, None)])          # Remote search ok, Remote fetch slow
    with pytest.raises(exa.ExaError) as caught:
        run(make_router(direct, remote, clock=clock).search_and_fetch("q", fetch_top=1))
    # pipeline 90, Direct search 25, Remote search 23 (done after 20), Direct fetch 25, Remote fetch 18 left
    assert timed.timeouts == [90, 25, 23, 25, 18]
    assert clock.now == 88 and caught.value.reason == "pipeline_timeout"
    assert caught.value.attempts[-1]["reason"] == "deadline_exceeded"


def test_pipeline_fetch_is_bounded_by_the_90_second_budget(monkeypatch):
    clock = Clock()
    timed = Timed(clock, monkeypatch)
    direct = Provider(timed, [(99, None), (2, None)])          # Direct search times out at 25 s
    remote = Provider(timed, [(20, None)])                     # Remote search succeeds after 20 s
    run(make_router(direct, remote, clock=clock).search_and_fetch("q", fetch_top=1))
    # outer pipeline wait_for (90), Direct search 25, Remote search 23, Direct fetch 25
    assert timed.timeouts == [90, 25, 23, 25]


def test_web_fetch_and_deep_keep_their_limits(monkeypatch):
    clock = Clock()
    timed = Timed(clock, monkeypatch)
    run(make_router(Provider(timed), Provider(timed), clock=clock).contents(["https://example.org/a"]))
    run(make_router(Provider(timed), Provider(timed), clock=clock).search(request(), deep=True))
    assert timed.timeouts == [25, 65]


def test_client_cancellation_is_not_counted_and_releases_a_probe():
    clock = Clock()
    breaker = exa.CircuitBreaker(clock)
    breaker.record(exa.ExaError("EXA_RATE_LIMITED"), exa.Config(KEY, "auto", 100, 10))
    clock.advance(11)
    direct, remote = Provider(steps=[(0, asyncio.CancelledError())]), Provider()
    with pytest.raises(asyncio.CancelledError):
        run(make_router(direct, remote, clock=clock, breaker=breaker).search(request()))
    assert remote.calls == 0
    assert breaker.check() is not None     # half-open again: the probe was released, nothing recorded


# ---------------------------------------------------------------- breaker

CONFIG = exa.Config(KEY, "auto", 100, 10)


def test_open_breaker_is_not_extended_by_reads_and_reports_its_code():
    clock = Clock()
    breaker = exa.CircuitBreaker(clock)
    breaker.record(exa.ExaError("EXA_QUOTA_EXHAUSTED"), CONFIG)
    for moment in (1, 50, 99.9):
        clock.now = moment
        with pytest.raises(exa.ExaError) as caught:
            breaker.check()
        assert caught.value.code == "EXA_QUOTA_EXHAUSTED" and caught.value.reason == "direct_circuit_open"
        breaker.record(caught.value, CONFIG)
    clock.now = 100
    assert breaker.check() is not None


def test_half_open_allows_exactly_one_probe():
    clock = Clock()
    breaker = exa.CircuitBreaker(clock)
    breaker.record(exa.ExaError("EXA_RATE_LIMITED"), CONFIG)
    clock.advance(10)
    probe = breaker.check()
    with pytest.raises(exa.ExaError, match="EXA_RATE_LIMITED"):
        breaker.check()
    breaker.release(probe)
    second = breaker.check()
    assert second not in (None, probe)
    breaker.succeed(second)
    assert breaker.check() is None


def test_probe_outcomes():
    clock = Clock()
    breaker = exa.CircuitBreaker(clock)
    breaker.record(exa.ExaError("EXA_RATE_LIMITED"), CONFIG)
    clock.advance(10)
    probe = breaker.check()
    breaker.record(exa.ExaError("EXA_RATE_LIMITED"), CONFIG)          # failed probe reopens
    breaker.succeed(probe)                                            # stale token cannot close
    with pytest.raises(exa.ExaError):
        breaker.check()
    clock.advance(10)
    probe = breaker.check()
    breaker.record(exa.ExaError("EXA_UNAVAILABLE"), CONFIG)           # no evidence about the limit
    breaker.release(probe)
    assert breaker.check() is not None                                # still half-open


def test_success_of_a_request_started_before_the_breaker_opened_does_not_close_it():
    clock = Clock()
    breaker = exa.CircuitBreaker(clock)
    early = breaker.check()
    breaker.record(exa.ExaError("EXA_QUOTA_EXHAUSTED"), CONFIG)
    breaker.succeed(early)
    with pytest.raises(exa.ExaError):
        breaker.check()


def test_lost_probe_release_expires_with_its_lease():
    clock = Clock()
    breaker = exa.CircuitBreaker(clock)
    breaker.record(exa.ExaError("EXA_RATE_LIMITED"), CONFIG)
    clock.advance(10)
    assert breaker.check() is not None
    clock.advance(exa.PROBE_LEASE_SECONDS)
    assert breaker.check() is not None


def test_concurrent_half_open_requests_send_one_direct_probe():
    clock = Clock()
    breaker = exa.CircuitBreaker(clock)
    breaker.record(exa.ExaError("EXA_RATE_LIMITED"), CONFIG)
    clock.advance(10)

    async def scenario():
        gate = asyncio.Event()

        class Gated(Provider):
            async def search(self, request, *, deep=False):
                self.calls += 1
                await gate.wait()
                return exa.envelope("exa_direct", [row("https://example.org/a")])
        direct, remote = Gated(), Provider()
        service = make_router(direct, remote, clock=clock, breaker=breaker)
        first = asyncio.create_task(service.search(request()))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        second = await service.search(request())
        gate.set()
        return direct.calls, remote.calls, second, await first
    direct_calls, remote_calls, second, first = run(scenario())
    assert (direct_calls, remote_calls) == (1, 1)
    assert second["fallbacks"][0]["reason"] == "direct_circuit_open"
    assert first["provider"] == "exa_direct"
    assert breaker.check() is None                                    # probe success closed it


def test_each_failure_is_counted_once_by_its_owner():
    clock = Clock()
    breaker = exa.CircuitBreaker(clock)
    direct = Provider(steps=[(0, exa.ExaError("EXA_QUOTA_EXHAUSTED", status=402))])
    remote = Provider(steps=[(0, exa.ExaError("EXA_RATE_LIMITED", status=429))])
    with pytest.raises(exa.ExaError) as caught:
        run(make_router(direct, remote, clock=clock, breaker=breaker).search(request()))
    assert [a["provider"] for a in caught.value.attempts] == ["exa_direct", "exa_remote_mcp"]
    clock.now = 99
    with pytest.raises(exa.ExaError, match="EXA_QUOTA_EXHAUSTED"):    # Remote 429 did not touch it
        breaker.check()
    clock.now = 100
    assert breaker.check() is not None


@pytest.mark.parametrize("code", ["EXA_AUTH_ERROR", "EXA_TIMEOUT", "EXA_UNAVAILABLE", "EXA_INVALID_REQUEST"])
def test_non_account_errors_never_open_the_breaker(code):
    clock = Clock()
    breaker = exa.CircuitBreaker(clock)
    try:
        run(make_router(Provider(steps=[(0, exa.ExaError(code))]), Provider(), clock=clock,
                        breaker=breaker).search(request()))
    except exa.ExaError:
        pass
    assert breaker.check() is None


def test_existing_fallback_rules_are_kept():
    # Auth errors still fall back to keyless Remote in auto mode; invalid requests do not.
    result = run(make_router(Provider(steps=[(0, exa.ExaError("EXA_AUTH_ERROR"))]), Provider())
                 .search(request()))
    assert result["fallbacks"][0]["configuration_error"] is True
    remote = Provider()
    with pytest.raises(exa.ExaError, match="EXA_INVALID_REQUEST"):
        run(make_router(Provider(steps=[(0, exa.ExaError("EXA_INVALID_REQUEST"))]), remote).search(request()))
    with pytest.raises(exa.ExaError, match="EXA_TIMEOUT"):
        run(make_router(Provider(steps=[(0, exa.ExaError("EXA_TIMEOUT"))]), remote, mode="direct")
            .search(request()))
    assert remote.calls == 0


def test_genuine_empty_result_does_not_fall_back():
    remote = Provider()
    result = run(make_router(Provider(results=[]), remote).search(request()))
    assert result["results"] == [] and remote.calls == 0


# ---------------------------------------------------------------- classification

@pytest.mark.parametrize("status,tag,code,reason", [
    (400, "INVALID_API_KEY", "EXA_INVALID_REQUEST", None),     # status first (Exa guidance)
    (500, "INVALID_REQUEST", "EXA_UNAVAILABLE", None),
    (403, "TEAM_BLOCKED", "EXA_AUTH_ERROR", None),
    (403, "PROHIBITED_CONTENT", "EXA_INVALID_REQUEST", "policy_blocked"),
    (400, "CONTENT_FILTER_ERROR", "EXA_INVALID_REQUEST", "policy_blocked"),
    (402, "X402_PAYMENT_REQUIRED", "EXA_QUOTA_EXHAUSTED", None),
    (429, "X402_TOO_MANY_UNPAID", "EXA_RATE_LIMITED", None),
    (200, "RATE_LIMIT_EXCEEDED", "EXA_RATE_LIMITED", None),     # error body with HTTP 200
    (0, "SERVICE_OVERLOADED", "EXA_UNAVAILABLE", None),        # tag found in MCP error text
])
def test_status_first_classification(status, tag, code, reason):
    error = exa.classify(status, {"tag": tag})
    assert (error.code, error.reason) == (code, reason)


def test_error_classes_are_distinct():
    assert exa.exception_error(httpx.ConnectError("x")).as_dict()["reason"] == "network_error"
    assert exa.exception_error(TimeoutError()).code == "EXA_TIMEOUT"
    for reason in ("invalid_provider_configuration", "invalid_cooldown_configuration",
                   "invalid_key_configuration"):
        assert exa.ExaError("EXA_INVALID_REQUEST", reason=reason).as_dict()["configuration_error"] is True
    assert exa.ExaError("EXA_INVALID_REQUEST", reason="invalid_query").as_dict()["configuration_error"] is False
