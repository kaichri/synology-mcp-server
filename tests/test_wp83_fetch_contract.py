"""WP8.3. Synthetic Exa wire responses with explicit, provider-independent oracles."""

import asyncio
import itertools
import json
from types import SimpleNamespace

import httpx
import pytest

import exa_provider as exa
import server
from test_web_v032_goldens import A, B, FOREIGN, PAGE, SECOND, capture, combined, fetch, remote_fetch, remote_pipeline

ONE = {"url": A, "text": "owned-A"}
TWO = {"url": B, "text": "owned-B"}
BOTH = {"results": [PAGE, SECOND]}
FAILED = "page_content_unavailable"


def run(case, mp):
    return asyncio.run(capture(case, mp))


def options(mode, body, batch=False):
    search = BOTH if batch else {"results": [PAGE]}
    if mode == "direct":
        return dict(mode=mode, direct={"/search": search, "/contents": body})
    raw = body if isinstance(body, str) else json.dumps(body)
    return dict(mode=mode, remote=remote_pipeline(raw, json.dumps(search)))


def check_error(error, reason=None, code="EXA_UNAVAILABLE"):
    assert error["code"] == code
    assert error["configuration_error"] is False
    if reason:
        assert error["reason"] == reason


def check_page(page, url, expected):
    assert page["requested_url"] == url
    if expected is None:
        assert page["text"] == ""
        check_error(page["error"])
    else:
        assert (page["url"], page["text"]) == (url, expected)
        assert "error" not in page


def check_single(mode, body, mp, expected=None, reason=None):
    opts = options(mode, body)
    single = run(fetch(**opts), mp)
    pipeline = run(combined(**opts), mp)
    direct = mode == "direct"
    lookup = {"direct": "/search", "type": "auto"} if direct else {"remote": "web_search_exa"}
    read = {"direct" if direct else "remote": "/contents" if direct else "web_fetch_exa", "urls": [A]}
    assert single["calls"] == [read] and pipeline["calls"] == [lookup, read]
    [page] = json.loads(pipeline["text"])["contents"]["results"]
    if expected is None:
        assert '"error"' in single["text"], single["text"]
        error = json.loads(single["text"])["error"]
        check_error(error, FAILED if direct else reason)
        assert page["error"] == error
    else:
        assert single["text"] == f"Title: \nURL: {A}\nPublished: \n{expected}"
    check_page(page, A, expected)


@pytest.mark.parametrize("mode", ["direct", "remote_mcp"])
@pytest.mark.parametrize("row,expected", [
    (ONE, "owned-A"), ({"id": A, "text": "by-id"}, "by-id"),
    (dict(ONE, id="opaque"), "owned-A"), (dict(ONE, id=A + "/"), "owned-A"),
    ({"url": A, "highlights": ["good"]}, "good"),
    ({"url": A, "text": " ", "highlights": ["good"]}, "good"),
    (dict(ONE, url=B), None), ({"id": B, "text": "from B"}, None),
    ({"text": "missing"}, None), ({"url": 123, "text": "wrong"}, None),
    (dict(ONE, url=A + "-moved"), None), (dict(ONE, url=A.replace("https:", "http:")), None),
    (dict(ONE, url=A.replace("//", "//www.")), None), (dict(ONE, url=A + "?q=1"), None),
    (dict(ONE, id=B), None), (dict(ONE, id=123), None),
    (dict(ONE, status=500), None), (dict(ONE, status="error"), None),
    (dict(ONE, error="failed", status="success"), None), (dict(ONE, success=False), None),
    (dict(ONE, error="failed"), None), (dict(ONE, isError=True), None),
    (dict(ONE, is_error=True), None),
    (dict(ONE, error={}), None), ({"url": A}, None), (dict(ONE, text=42), None),
    (dict(ONE, text="", highlights=[None, " "]), None),
])
def test_single_identity_status_and_content(mode, row, expected, monkeypatch):
    check_single(mode, {"results": [row]}, monkeypatch, expected)


@pytest.mark.parametrize("mode", ["direct", "remote_mcp"])
@pytest.mark.parametrize("extra", [
    {"status": "error"}, {"status": 500}, {"success": False},
    {"statuses": [{"id": A + "/", "status": "error"}]},
    {"statuses": [{"id": A, "status": "success"}, {"id": A + "/", "status": "error"}]},
    {"statuses": [{"id": A, "status": "success", "error": {"tag": "failed"}}]},
    {"statuses": [{"id": B, "url": A, "status": "error"}]},
    {"statuses": [{"id": A, "status": 500}]}, {"statuses": "wrong"},
    {"statuses": [{"id": A}]}, {"statuses": [None]}, {"statuses": [{"status": "error"}]},
])
def test_envelope_and_normalized_status_veto_success(mode, extra, monkeypatch):
    check_single(mode, {"results": [ONE], **extra}, monkeypatch)


@pytest.mark.parametrize("mode", ["direct", "remote_mcp"])
@pytest.mark.parametrize("wire", [
    '{"results":[{"url":"B","url":"A","text":"from B"}]}',
    '{"results":[{"id":"B","id":"A","text":"from B"}]}',
    '{"results":[{"url":"B","text":"foreign"}],"results":[{"url":"A","text":"own"}]}',
    '{"results":[{"url":"A","status":"error","status":"success","text":"bad"}]}',
])
def test_duplicate_json_keys_on_wire(mode, wire, monkeypatch):
    wire = wire.replace('"A"', json.dumps(A)).replace('"B"', json.dumps(B))
    if mode == "remote_mcp":
        check_single(mode, wire, monkeypatch)
        return
    calls = []

    def sender(request):
        calls.append(request.url.path)
        if request.url.path == "/search":
            return httpx.Response(200, json={"results": [PAGE]})
        assert json.loads(request.content)["urls"] == [A]
        return httpx.Response(200, content=wire.encode())

    direct = exa.DirectExaApiProvider("synthetic", transport=httpx.MockTransport(sender))
    router = exa.ExaRouter(exa.Config("synthetic", "direct"), None, direct=direct, circuit=exa.CircuitBreaker())
    monkeypatch.setattr(server, "_exa_router", lambda: router)
    single = asyncio.run(server.web_fetch(A))
    pipeline = json.loads(asyncio.run(server.web_search_and_fetch("q")))
    assert calls == ["/contents", "/search", "/contents"]
    assert '"error"' in single
    check_error(json.loads(single)["error"])
    if "error" in pipeline:
        check_error(pipeline["error"])
    else:
        check_page(pipeline["contents"]["results"][0], A, None)


@pytest.mark.parametrize("raw", [
    f"  URL: {B}\nfrom B", "Title: Source\nURL: \nfrom B", "Title: no source\nfrom B",
    "[null,", "[true,", "[1,", "null", "false", '"not a page"', "Error: provider failed",
    "Fetch results:\n" + json.dumps({"results": [TWO]}),
    f"Title: A\nURL: {A}\nfirst\n" + json.dumps({"results": [TWO]}),
    '~~~json\n{"results":[]}\n~~~', '    {"results":[',
])
def test_mixed_or_incomplete_is_never_plain_text(raw, monkeypatch):
    check_single("remote_mcp", raw, monkeypatch)


@pytest.mark.parametrize("body", [b'{"results":[', b'{"results":null}', b'{"results":[NaN]}',
                                 b'{"results":[],"error":"failed"}', b'null', b'\xff'])
def test_direct_malformed_response_is_a_provider_failure(body):
    direct = exa.DirectExaApiProvider(
        "synthetic", transport=httpx.MockTransport(lambda r: httpx.Response(200, content=body)))
    with pytest.raises(exa.ExaError) as caught:
        asyncio.run(direct.contents([A]))
    check_error(caught.value.as_dict(), "malformed_response")


def test_invalid_unicode_is_rejected_after_wire_decoding(monkeypatch):
    wire = json.dumps({"results": [dict(ONE, text="\ud800")]})
    check_single("remote_mcp", wire, monkeypatch, reason=FAILED)
    provider = exa.DirectExaApiProvider(
        "synthetic", transport=httpx.MockTransport(lambda r: httpx.Response(200, content=wire.encode())))
    [page] = asyncio.run(provider.contents([A]))["results"]
    check_page(page, A, None)


@pytest.mark.parametrize("mode", ["direct", "remote_mcp"])
def test_valid_status_and_invalid_neighbour_stay_separate(mode, monkeypatch):
    body = {"results": [ONE, TWO], "statuses": [{"id": A + "/", "status": "success"},
                                                  {"id": B, "status": "error"}]}
    r = run(combined(**options(mode, body, batch=True)), monkeypatch)
    first, second = json.loads(r["text"])["contents"]["results"]
    check_page(first, A, "owned-A")
    check_page(second, B, None)


@pytest.mark.parametrize("raw", [
    f"Title: A\nURL: {A}\nfirst\nTitle: unassigned",
    json.dumps({"results": [dict(ONE, unrelated=TWO)], "extra": TWO}),
])
def test_only_validated_fields_rendered(raw, monkeypatch):
    output = run(fetch(**options("remote_mcp", raw)), monkeypatch)["text"]
    assert output == (f"Title: A\nURL: {A}\nPublished: \nfirst\n" if raw.startswith("Title:")
                      else f"Title: \nURL: {A}\nPublished: \nowned-A")


@pytest.mark.parametrize("mode", ["direct", "remote_mcp"])
@pytest.mark.parametrize("rows,expected", [
    ([TWO, ONE], ("owned-A", "owned-B")),
    ([ONE, dict(TWO, error="failed")], ("owned-A", None)),
    ([ONE, dict(TWO, status=500)], ("owned-A", None)),
    ([ONE, {"url": B}], ("owned-A", None)),
    ([ONE, TWO, dict(TWO, text="dup")], ("owned-A", None)),
    ([ONE, dict(TWO, id=A)], (None, None)),
    ([ONE, TWO, None, "foreign", {"url": FOREIGN, "text": "other"}], ("owned-A", "owned-B")),
    ([ONE, dict(TWO, id=FOREIGN)], ("owned-A", None)),
    ([TWO], (None, "owned-B")), ([], (None, None)),
])
def test_batch_contract(mode, rows, expected, monkeypatch):
    r = run(combined(**options(mode, {"results": rows}, batch=True)), monkeypatch)
    assert len(r["calls"]) == 2 and r["calls"][-1]["urls"] == [A, B]
    pages = json.loads(r["text"])["contents"]["results"]
    for p, url, text in zip(pages, [A, B], expected, strict=True):
        check_page(p, url, text)


def test_source_error_does_not_discard_preceding_entry(monkeypatch):
    raw = f"Title: A\nURL: {A}\nfirst\nTitle: B\nURL: {B}\nURL: {FOREIGN}\nwrong"
    output = run(combined(**options("remote_mcp", raw, batch=True)), monkeypatch)
    first, second = json.loads(output["text"])["contents"]["results"]
    check_page(first, A, "first\n")
    check_page(second, B, None)


@pytest.mark.parametrize("blocks,expected", [
    (["Fetch results:", json.dumps({"results": [TWO]})], (None, "owned-B")),
    ([json.dumps({"results": [ONE]}), '{"error":"failed"}'], ("owned-A", None)),
    ([json.dumps({"results": [ONE]}), '{"results":['], ("owned-A", None)),
    ([f"Title: A\nURL: {A}\nfrom A", json.dumps({"results": [TWO]})], ("from A\n", "owned-B")),
    (["opaque", "second"], (None, None)),
])
def test_real_call_mcp_preserves_fetch_boundaries_only(blocks, expected, monkeypatch):
    calls = []

    class Client:
        def __init__(self, _): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *_): calls.append("closed")

        async def call_tool(self, name, args):
            calls.append((name, args.get("urls")))
            texts = [json.dumps(BOTH)] if name == "web_search_exa" else blocks
            return SimpleNamespace(is_error=False, content=[SimpleNamespace(text=t) for t in texts])

    monkeypatch.setattr(server, "Client", Client)
    monkeypatch.setenv("EXA_PROVIDER", "remote_mcp")
    monkeypatch.delenv("EXA_API_KEY", raising=False)
    assert asyncio.run(server.call_mcp("local", "other", {})) == "\n".join(blocks)
    calls.clear()
    text = asyncio.run(server.web_fetch(A))
    pipeline = json.loads(asyncio.run(server.web_search_and_fetch("q", 2, 2)))
    assert calls == [("web_fetch_exa", [A]), "closed", ("web_search_exa", None), "closed",
                     ("web_fetch_exa", [A, B]), "closed"]
    if expected[0] is None:
        assert '"error"' in text
        check_error(json.loads(text)["error"])
    else:
        assert expected[0] in text and "owned-B" not in text and "failed" not in text
    for p, url, value in zip(pipeline["contents"]["results"], [A, B], expected, strict=True):
        check_page(p, url, value)


def test_order_and_unrelated_rows_cannot_replace_or_reuse_content():
    # Exhaustive small permutations. Expected values are independent of the matcher.
    async def verify():
        for extra, expected in [
            (None, ("owned-A", "owned-B")), ({"text": "anonymous"}, ("owned-A", "owned-B")),
            ({"url": FOREIGN, "text": "other"}, ("owned-A", "owned-B")),
            (dict(TWO, id=A), (None, None)), (dict(TWO, error="bad"), ("owned-A", None)),
            (dict(ONE, id=FOREIGN), (None, "owned-B")),
        ]:
            for rows in itertools.permutations([ONE, TWO, extra]):
                body = {"results": rows}

                async def remote(tool, args):
                    return json.dumps(body)

                direct = exa.DirectExaApiProvider(
                    "synthetic", transport=httpx.MockTransport(lambda r: httpx.Response(200, json=body)))
                for provider in [direct, exa.RemoteExaMcpProvider(remote)]:
                    result = await provider.contents([A, B])
                    for p, url, value in zip(result["results"], [A, B], expected, strict=True):
                        check_page(p, url, value)

    asyncio.run(verify())


def test_auto_batches_only_retryable_failures(monkeypatch):
    c, d = A + "c", A + "d"
    pages = [ONE, TWO, {"url": c, "text": "c"}, {"url": d, "text": "d"}]
    case = combined(direct={
        "/search": {"results": pages},
        "/contents": {"results": [ONE, dict(TWO, status=500), {"url": c}, pages[3]],
                      "statuses": [{"id": d + "/", "status": "error", "error": {"tag": "CRAWL_NOT_FOUND"}}]},
    }, remote=remote_fetch(json.dumps({"results": [pages[2], TWO]})))
    case.arguments.update(num_results=4, fetch_top=4)
    output = run(case, monkeypatch)
    assert output["calls"] == [{"direct": "/search", "type": "auto"},
                               {"direct": "/contents", "urls": [A, B, c, d]},
                               {"remote": "web_fetch_exa", "urls": [B, c]}]
    first, second, third, fourth = json.loads(output["text"])["contents"]["results"]
    check_page(first, A, "owned-A")
    check_page(second, B, "owned-B")
    check_page(third, c, "c")
    assert fourth["requested_url"] == d and fourth["text"] == ""
    check_error(fourth["error"], FAILED, "EXA_INVALID_REQUEST")


def test_auto_foreign_single_requires_remote_proof(monkeypatch):
    result = run(fetch(direct={"/contents": {"results": [TWO]}},
                       remote=remote_fetch(json.dumps({"results": [ONE]}))), monkeypatch)
    assert result["calls"] == [{"direct": "/contents", "urls": [A]},
                               {"remote": "web_fetch_exa", "urls": [A]}]
    assert "owned-A" in result["text"] and "owned-B" not in result["text"]


@pytest.mark.parametrize("mode", ["direct", "remote_mcp"])
def test_equivalent_requested_urls_cannot_share_one_row(mode, monkeypatch):
    search = {"results": [ONE, dict(ONE, url=A + "/")]}
    opts = options(mode, {"results": [ONE]})
    if mode == "direct":
        opts["direct"]["/search"] = search
    else:
        opts["remote"]["web_search_exa"] = json.dumps(search)
    result = run(combined(**opts), monkeypatch)
    assert result["calls"][-1]["urls"] == [A, A + "/"]
    for row, url in zip(json.loads(result["text"])["contents"]["results"], [A, A + "/"], strict=True):
        check_page(row, url, None)


def test_duplicate_member_poison_is_local_but_vetoes_every_named_source(monkeypatch):
    # A and FOREIGN are both claimed by the duplicate row. B is independent.
    wire = ('{"results":[' + json.dumps(ONE) + ',' + json.dumps(TWO)
            + ',{"url":"' + A + '","url":"' + FOREIGN + '","text":"wrong"}]}')
    result = run(combined(**options("remote_mcp", wire, batch=True)), monkeypatch)
    first, second = json.loads(result["text"])["contents"]["results"]
    check_page(first, A, None)
    check_page(second, B, "owned-B")


@pytest.mark.parametrize("seconds,expected_remote", [(6.999, 0), (7, 1)])
def test_bad_direct_page_uses_only_remaining_budget(seconds, expected_remote, monkeypatch):
    from test_search_reliability import Clock, Provider, Timed, make_router

    clock = Clock()
    timed = Timed(clock, monkeypatch)

    def send(request):
        clock.advance(25)
        return httpx.Response(200, json={"results": [TWO]})

    direct = exa.DirectExaApiProvider("synthetic", transport=httpx.MockTransport(send))
    remote = Provider(timed, steps=[(20, None)])
    router = make_router(direct, remote, clock=clock)
    with pytest.raises(exa.ExaError) as caught:
        asyncio.run(router.contents([A], deadline=exa.Deadline(25 + seconds, clock=clock)))
    assert caught.value.code == "EXA_TIMEOUT"
    assert caught.value.reason == ("deadline_exceeded" if expected_remote else "skipped_deadline")
    assert remote.calls == expected_remote
    assert timed.timeouts == ([25, 5] if expected_remote else [25])


@pytest.mark.parametrize("during", ["direct", "remote"])
def test_cancel_fetch_releases_transport_and_half_open_probe(during):
    from test_search_reliability import Clock, CONFIG

    async def verify():
        clock = Clock()
        breaker = exa.CircuitBreaker(clock)
        breaker.record(exa.ExaError("EXA_RATE_LIMITED"), CONFIG)
        clock.advance(11)
        entered = asyncio.Event()
        events = []

        async def hold():
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                events.append("released")

        async def direct(request):
            events.append("direct")
            if during == "direct":
                await hold()
            return httpx.Response(200, json={"results": [TWO]})

        async def remote(tool, args):
            events.append("remote")
            await hold()

        service = exa.ExaRouter(CONFIG, exa.RemoteExaMcpProvider(remote), circuit=breaker,
                                direct=exa.DirectExaApiProvider("synthetic", transport=httpx.MockTransport(direct)))
        task = asyncio.create_task(service.contents([A]))
        try:
            await asyncio.wait_for(entered.wait(), 2)
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert events == (["direct", "released"] if during == "direct" else ["direct", "remote", "released"])
        # A completed Direct response closes the account probe before a page fallback.
        assert (breaker.check() is not None) == (during == "direct")

    asyncio.run(verify())
