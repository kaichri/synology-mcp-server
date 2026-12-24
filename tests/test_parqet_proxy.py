"""Parqet proxy against a simulated Parqet: sign-in service and MCP server. Synthetic data only."""
import asyncio
import json
import logging
import re
from urllib.parse import parse_qs, parse_qsl, urlsplit

import httpx2
import pytest

import listeners
import parqet_proxy as pp
from oauth_store import Store
from test_oauth import (  # noqa: F401 (fixtures)
    BASE, CLAUDE, CLAUDE_CALLBACK, PASSWORD, apps, authorize, claude_cimd, config, exchange, initialize, password_hash,
    rpc_response, tokens, tools_list,
)

CLIENT_ID = "01234567-89ab-7000-8000-000000000000"
READS = ("help", "faq", "get_user", "list_portfolios", "get_portfolio", "query_portfolio", "get_activity_summary",
         "get_activities", "get_performance")
WRITES = ("create_portfolio", "create_holding", "add_valuation_quotes", "add_activities", "delete_activities")
ALL_SCOPES = "mcp:read mcp:write offline_access"
RESULT = {"content": [{"type": "text", "text": '{"n":1.1,"s":"\u00e4"}'}, {"type": "text", "text": "2 rows"}],
          "structuredContent": {"n": 1.1, "s": "\u00e4", "none": None, "list": [1, "x"]}, "_meta": {"k": "v"}}
TOOL_ERROR = {"content": [{"type": "text", "text": "Error: Portfolio not found: x"}], "isError": True}


def tool(name, hint):
    return {"name": "parqet_" + name, "description": f"Synthetic {name}.", "execution": {"taskSupport": "forbidden"},
            "inputSchema": {"$schema": "http://json-schema.org/draft-07/schema#", "type": "object",
                            "properties": {"portfolioId": {"type": "string", "pattern": "^x"}}},
            "annotations": {"readOnlyHint": hint, "destructiveHint": name == "delete_activities", "openWorldHint": False},
            "_meta": {"securitySchemes": [{"type": "oauth2", "scopes": ["portfolio:x"]}], "other": 1}}


class Parqet:
    """One valid token pair at a time, sessions, paged tool list; behaves like the probed server."""

    def __init__(self):
        self.tools = [tool(n, True) for n in READS] + [tool(n, False) for n in WRITES]
        self.pair, self.sessions, self.calls, self.log = 0, set(), [], []
        self.answer = lambda name, arguments: RESULT
        self.before = {}  # method -> async hook, may return a response
        self.renewals, self.verifier, self.sse, self.token_status = 0, None, False, 200

    access = property(lambda self: f"SECRET-ACCESS-{self.pair}")
    refresh = property(lambda self: f"SECRET-REFRESH-{self.pair}")

    async def __call__(self, request):
        body = request.content
        if str(request.url) == pp.TOKEN_URL:
            form = dict(parse_qsl(body.decode()))
            if "token" in self.before:
                await self.before["token"]()
            if form["grant_type"] == "refresh_token":
                self.renewals += 1
                if form["refresh_token"] != self.refresh or self.token_status != 200:
                    return httpx2.Response(self.token_status if self.token_status != 200 else 400, json={"error": "invalid_grant"})
            else:
                assert form["code"] == "good" and form["redirect_uri"] == BASE + "/oauth/parqet/callback"
                self.verifier = form["code_verifier"]
            self.pair += 1
            return httpx2.Response(200, json={"access_token": self.access, "refresh_token": self.refresh, "expires_in": 3600,
                                              "scope": "", "token_type": "Bearer"})  # as Parqet really answers
        assert str(request.url) == pp.MCP_URL, "nothing but the MCP endpoint and the token endpoint"
        message = json.loads(body)
        method, params = message["method"], message.get("params") or {}
        self.log.append(method)
        if request.headers["authorization"] != "Bearer " + self.access:
            return httpx2.Response(401, json={"error": "invalid"})
        hook = self.before.get(method)
        if hook and (reply := await hook()) is not None:
            return reply
        if method == "initialize":
            self.sessions.add(session := f"s{len(self.log)}")
            return self.reply(message, {"protocolVersion": "2025-06-18", "capabilities": {}}, {"mcp-session-id": session})
        if request.headers.get("mcp-session-id") not in self.sessions:
            return httpx2.Response(404, json={"error": "session not found"})
        if method == "notifications/initialized":
            return httpx2.Response(202)
        if method == "tools/list":
            return self.reply(message, {"tools": self.tools[7:]} if params.get("cursor") else
                              {"tools": self.tools[:7], "nextCursor": "2"})
        self.calls.append((params["name"], params.get("arguments")))
        answer = self.answer(params["name"], params.get("arguments"))
        if "code" in answer:
            return httpx2.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "error": answer})
        return self.reply(message, answer)

    def reply(self, message, result, headers=None):
        text = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}, ensure_ascii=False)
        if self.sse:
            return httpx2.Response(200, text=f": ping\n\nevent: message\ndata: {text}\n\n",
                                   headers={"content-type": "text/event-stream", **(headers or {})})
        return httpx2.Response(200, text=text, headers={"content-type": "application/json", **(headers or {})})


@pytest.fixture
def parqet(monkeypatch):
    server = Parqet()
    monkeypatch.setattr(pp, "_transport", httpx2.MockTransport(server))
    return server


async def no_tools():
    return []


@pytest.fixture
def store(tmp_path):
    store = Store(str(tmp_path / "db.sqlite3"))
    yield store
    store.close()


def run(store, work, tools=no_tools):
    async def main():
        proxy = pp.ParqetProxy(store, tools)
        if not proxy.connected:
            await proxy.connect(CLIENT_ID, "good", "v" * 64, BASE + "/oauth/parqet/callback")
        return await work(proxy)
    return asyncio.run(main())


def sign_in(public, action="connect", client_id=CLIENT_ID, password=PASSWORD):
    page = public.get("/oauth/parqet")
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    return public.post("/oauth/parqet", headers={"Origin": BASE}, follow_redirects=False, data={
        "csrf": csrf, "username": "owner", "password": password, "client_id": client_id, "action": action})


def parqet_url(reply):
    assert reply.status_code == 200 and reply.headers["refresh"].startswith("0;url="), reply.text
    return reply.headers["refresh"].removeprefix("0;url=")


def connect(public):
    query = parse_qs(urlsplit(parqet_url(sign_in(public))).query)
    return public.get("/oauth/parqet/callback", params={"code": "good", "state": query["state"][0]})


def call(client, headers, name, arguments=None):
    params = {"name": name} if arguments is None else {"name": name, "arguments": arguments}
    return rpc_response(client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": params}))


def mirrored(listed):
    return {t["name"]: t for t in listed if t["name"].startswith("parqet_")}


# ------------------------------------------------------------------ mirror and access


def test_all_tools_and_answers_pass_unchanged(apps, parqet):
    _, public, _ = apps
    assert connect(public).status_code == 200
    listed, headers = tools_list(public, tokens(public, scope=ALL_SCOPES)["access_token"])
    found = mirrored(listed)
    assert len(found) == 14 and [t["name"] for t in parqet.tools] == list(found)
    for original in parqet.tools:
        scope = ["mcp:read" if original["annotations"]["readOnlyHint"] else "mcp:write"]
        schemes = [{"type": "oauth2", "scopes": scope}]
        assert found[original["name"]] == {**original, "securitySchemes": schemes,
                                           "_meta": {"other": 1, "securitySchemes": schemes}}
    arguments = {"portfolioIds": ["\u00e4"], "limit": 1.5, "none": None, "nested": {"a": [1]}}
    for original in parqet.tools:
        assert call(public, headers, original["name"], arguments)["result"] == RESULT
        assert parqet.calls[-1] == (original["name"], arguments)
    call(public, headers, "parqet_help")
    assert parqet.calls[-1] == ("parqet_help", None)
    parqet.answer = lambda *_: TOOL_ERROR
    assert call(public, headers, "parqet_get_portfolio", {"portfolioId": "x"})["result"] == TOOL_ERROR
    parqet.answer = lambda *_: {"code": -32602, "message": "Invalid arguments", "data": {"path": "x"}}
    assert call(public, headers, "parqet_get_portfolio", {})["error"] == {
        "code": -32602, "message": "Invalid arguments", "data": {"path": "x"}}


def test_new_and_changed_tools_are_taken_over_and_only_the_hint_grants_reading(apps, parqet, monkeypatch):
    _, public, _ = apps
    monkeypatch.setattr(pp, "CATALOG_SECONDS", 0)
    monkeypatch.setattr(pp.ParqetProxy.tools, "__kwdefaults__", {"max_age": 0})
    connect(public)
    token = tokens(public)["access_token"]  # mcp:read
    listed, headers = tools_list(public, token)
    assert set(mirrored(listed)) == {"parqet_" + n for n in READS}
    parqet.tools[0]["inputSchema"]["properties"]["new"] = {"type": "number"}
    unclear = [tool("n1", True), tool("n2", False), tool("n3", None), tool("n4", "true"), tool("n5", 1),
               {"name": "parqet_n6"}, {**tool("n7", True), "annotations": None}, {**tool("n8", True), "name": "future"}]
    parqet.tools += unclear + [{**tool("n9", True), "name": "current_time"}, "broken", {"name": 5}]
    listed, headers = tools_list(public, token)
    names = [t["name"] for t in listed]
    assert set(names) >= {"parqet_n1", "future"} and names.count("current_time") == 1
    assert not {"parqet_n2", "parqet_n3", "parqet_n4", "parqet_n5", "parqet_n6", "parqet_n7"} & set(names)
    assert "new" in mirrored(listed)["parqet_help"]["inputSchema"]["properties"]
    before = len(parqet.calls)
    for name in ("parqet_n2", "parqet_n3", "parqet_n4", "parqet_n6", "parqet_n7", "parqet_unheard", "parqet_add_activities"):
        refused = call(public, headers, name, {})["result"]
        assert refused["isError"] and "mcp:write" in refused["content"][0]["text"], name
        assert 'scope="mcp:write"' in refused["_meta"]["mcp/www_authenticate"][0]
    assert len(parqet.calls) == before
    assert call(public, headers, "future", {})["result"] == RESULT
    full, headers = tools_list(public, tokens(public, scope=ALL_SCOPES)["access_token"])
    assert {"parqet_n1", "parqet_n2", "parqet_n3", "parqet_n7", "future"} <= {t["name"] for t in full}
    assert call(public, headers, "parqet_n3", {})["result"] == RESULT


def test_a_withdrawn_hint_ends_read_access(store, parqet):
    async def work(proxy):
        assert await proxy.call("parqet_faq", {}, False) == RESULT
        parqet.tools[1]["annotations"]["readOnlyHint"] = False
        await proxy.tools(max_age=0)
        assert await proxy.call("parqet_faq", {}, False) is None
    run(store, work)
    assert len(parqet.calls) == 1


def test_only_authenticated_grants_reach_parqet(apps, parqet, claude_cimd):
    lan, public, _ = apps
    connect(public)
    for client, token in ((lan, None), (public, "test-only-legacy-token")):
        listed, headers = tools_list(client, token)
        assert not mirrored(listed)
        for name in ("parqet_get_user", "parqet_add_activities"):
            reply = call(client, headers, name, {})
            assert "error" in reply or reply["result"]["isError"]
    # The same grant means the same access for every client.
    code = authorize(public, client_id=CLAUDE, redirect_uri=CLAUDE_CALLBACK, scope=ALL_SCOPES)
    token = exchange(public, code, client_id=CLAUDE, redirect_uri=CLAUDE_CALLBACK).json()["access_token"]
    listed, headers = tools_list(public, token)
    assert len(mirrored(listed)) == 14 and parqet.calls == []
    # Neither a CK MCP tool nor a mistyped name is forwarded.
    assert "text" in call(public, headers, "current_time", {})["result"]["content"][0]
    call(public, headers, "worker_exekute", {"prompt": "private"})
    assert parqet.calls == []


def test_without_connection_nothing_changes(apps, parqet):
    _, public, _ = apps
    listed, headers = tools_list(public, tokens(public, scope=ALL_SCOPES)["access_token"])
    assert not mirrored(listed)
    call(public, headers, "parqet_get_user", {})
    assert parqet.log == [] and parqet.pair == 0


def test_event_stream_answers(store, parqet):
    parqet.sse = True
    assert run(store, lambda p: p.call("parqet_get_user", {}, False)) == RESULT


# ------------------------------------------------------------------ tokens


def test_parallel_calls_renew_once_and_wait_for_running_calls(store, parqet):
    async def work(proxy):
        await proxy.tools()
        gate, entered = asyncio.Event(), asyncio.Event()

        async def slow():
            if not entered.is_set():
                entered.set()
                await gate.wait()
        parqet.before["tools/call"] = slow
        running = asyncio.create_task(proxy.call("parqet_get_user", {}, False))
        await entered.wait()
        proxy._state["expires"] = 0
        others = [asyncio.create_task(proxy.call("parqet_get_user", {}, False)) for _ in range(20)]
        await asyncio.sleep(0.05)
        assert parqet.renewals == 0  # the running call keeps its valid token
        gate.set()
        assert await asyncio.gather(running, *others) == [RESULT] * 21
    run(store, work)
    assert parqet.renewals == 1 and parqet.pair == 2


def test_a_cancelled_request_neither_loses_nor_doubles_a_renewal(store, parqet):
    async def work(proxy):
        await proxy.tools()
        gate, entered = asyncio.Event(), asyncio.Event()

        async def slow():
            entered.set()
            await gate.wait()
        parqet.before["token"] = slow
        proxy._state["expires"] = 0
        first = asyncio.create_task(proxy.call("parqet_get_user", {}, False))
        await entered.wait()
        first.cancel()
        second = asyncio.create_task(proxy.call("parqet_get_user", {}, False))
        await asyncio.sleep(0.02)
        gate.set()
        assert await second == RESULT
        with pytest.raises(asyncio.CancelledError):
            await first
    run(store, work)
    assert parqet.renewals == 1
    parqet.before.clear()
    assert run(store, lambda p: p.call("parqet_get_user", {}, False)) == RESULT  # restart with the stored pair


def test_a_refused_token_is_renewed_for_reads_and_before_writes(store, parqet):
    async def work(proxy):
        await proxy.tools()
        for name in ("parqet_get_user", "parqet_add_activities"):
            proxy._state["access"], proxy._checked = "revoked", proxy._checked - 10
            assert await proxy.call(name, {}, True) == RESULT
    run(store, work)
    assert parqet.renewals == 2 and len(parqet.calls) == 2


def test_failed_renewals(store, parqet, caplog):
    async def work(proxy):
        await proxy.tools()
        proxy._state["expires"] = 0
        parqet.token_status = 503
        assert "503" in (await proxy.call("parqet_get_user", {}, False))["content"][0]["text"]
        parqet.token_status = 200
        assert await proxy.call("parqet_get_user", {}, False) == RESULT  # temporary: the pair was kept
        proxy._state.update(expires=0, refresh="replaced")
        for _ in range(3):
            assert "/oauth/parqet" in (await proxy.call("parqet_get_user", {}, False))["content"][0]["text"]
        assert proxy.needs_sign_in and await proxy.listed() == []
    run(store, work)
    assert parqet.renewals == 3  # a refused pair is never tried again
    assert "SECRET" not in store.one("SELECT value FROM settings WHERE name='parqet_connection'")["value"]


def test_a_pair_that_could_not_be_stored_is_stored_later(store, parqet, monkeypatch):
    import sqlite3
    execute = store.execute

    async def work(proxy):
        await proxy.tools()

        def full(sql, params=()):
            raise sqlite3.OperationalError("disk full")
        monkeypatch.setattr(store, "execute", full)
        proxy._state["expires"] = 0
        assert await proxy.call("parqet_get_user", {}, False) == RESULT
        monkeypatch.setattr(store, "execute", execute)
        assert await proxy.call("parqet_get_user", {}, False) == RESULT
    run(store, work)
    assert parqet.refresh in store.one("SELECT value FROM settings WHERE name='parqet_connection'")["value"]


# ------------------------------------------------------------------ sessions, failures, writes


@pytest.mark.parametrize("name", ["parqet_get_user", "parqet_add_activities"])
def test_a_lost_session_is_replaced(store, parqet, name):
    async def work(proxy):
        assert await proxy.call(name, {}, True) == RESULT
        parqet.sessions.clear()
        proxy._checked -= 10
        assert await proxy.call(name, {}, True) == RESULT
    run(store, work)
    assert len(parqet.calls) == 2


FAILURES = {
    "502": (lambda: httpx2.Response(502, text="<html>"), True),
    "unreadable": (lambda: httpx2.Response(200, text="{"), True),
    "dropped": (lambda: (_ for _ in ()).throw(httpx2.ReadError("SECRET detail")), True),
    "read timeout": (lambda: (_ for _ in ()).throw(httpx2.ReadTimeout("")), True),
    "no connection": (lambda: (_ for _ in ()).throw(httpx2.ConnectError("")), False),
    "redirect": (lambda: httpx2.Response(302, headers={"location": "https://evil.example"}), False),
    "401": (lambda: httpx2.Response(401), False),
    "404": (lambda: httpx2.Response(404), False),
    "429": (lambda: httpx2.Response(429), False),
}


@pytest.mark.parametrize("case", FAILURES)
@pytest.mark.parametrize("write", [False, True])
def test_failed_calls_and_writes_are_never_repeated(store, parqet, case, write):
    reply, unclear = FAILURES[case]

    async def fail():
        return reply()
    parqet.before["tools/call"] = fail
    name = "parqet_delete_activities" if write else "parqet_get_user"
    result = run(store, lambda p: p.call(name, {}, True))
    text = result["content"][0]["text"]
    assert result["isError"] and "SECRET" not in text and "evil" not in text
    attempts = parqet.log.count("tools/call")
    if write:
        assert attempts == 1
        assert ("outcome of this write is unknown" in text) is unclear and ("Nothing was changed" in text) is not unclear
    else:
        assert attempts == (2 if case in ("401", "404") else 1)


def test_a_hanging_write_times_out_once(store, parqet, monkeypatch):
    async def hang():
        await asyncio.sleep(5)

    async def work(proxy):
        await proxy.tools()
        parqet.before["tools/call"] = hang
        monkeypatch.setattr(pp.ParqetProxy._send, "__kwdefaults__", {"notify": False, "timeout": 0.1})
        return await proxy.call("parqet_add_activities", {}, True)
    assert "unknown" in run(store, work)["content"][0]["text"]
    assert parqet.log.count("tools/call") == 1


def test_a_write_is_not_sent_when_the_check_before_it_fails(store, parqet):
    async def down():
        return httpx2.Response(503)

    async def work(proxy):
        await proxy.tools()
        proxy._checked -= 10
        parqet.before["tools/list"] = down
        return await proxy.call("parqet_add_activities", {}, True)
    assert "Nothing was changed" in run(store, work)["content"][0]["text"]
    assert "tools/call" not in parqet.log


def test_an_outage_never_affects_the_other_tools(apps, parqet, monkeypatch):
    _, public, oauth = apps
    connect(public)
    token = tokens(public, scope=ALL_SCOPES)["access_token"]
    assert len(mirrored(tools_list(public, token)[0])) == 14
    monkeypatch.setattr(pp, "LIST_SECONDS", 0.1)

    async def hang():
        await asyncio.sleep(5)
    parqet.before["tools/list"] = hang
    oauth.parqet._checked -= 1000
    before = parqet.log.count("tools/list")
    listed, headers = tools_list(public, token)
    assert len(mirrored(listed)) == 14  # the known tools stay
    tools_list(public, token)
    assert parqet.log.count("tools/list") == before + 1  # and Parqet gets a pause
    assert "text" in call(public, headers, "current_time", {})["result"]["content"][0]


def test_an_oversized_answer_is_refused(store, parqet, monkeypatch):
    monkeypatch.setattr(pp, "MAX_RESPONSE_BYTES", 20_000)
    parqet.answer = lambda *_: {"content": [{"type": "text", "text": "x" * 30_000}]}
    assert "too large" in run(store, lambda p: p.call("parqet_get_user", {}, False))["content"][0]["text"]


def test_logs_contain_no_token_argument_or_result(apps, parqet, caplog):
    _, public, _ = apps
    with caplog.at_level(logging.DEBUG, logger="ck.parqet"):
        connect(public)
        _, headers = tools_list(public, tokens(public, scope=ALL_SCOPES)["access_token"])
        parqet.answer = lambda *_: {"content": [{"type": "text", "text": "PRIVATE-RESULT"}]}
        call(public, headers, "parqet_get_user", {"a": "PRIVATE-ARGUMENT"})
        call(public, headers, "parqet_PRIVATE-NAME", {})
    text = " ".join(r.getMessage() for r in caplog.records if r.name == "ck.parqet")
    assert "tool=parqet_get_user write=False outcome=ok" in text and "tool=<unknown>" in text
    assert "PRIVATE" not in text and "SECRET" not in text


# ------------------------------------------------------------------ owner page


def test_sign_in_is_bound_single_use_and_shows_no_secret(apps, parqet):
    _, public, oauth = apps
    page = public.get("/oauth/parqet")
    assert BASE + "/oauth/parqet/callback" in page.text and "form-action 'self';" in page.headers["content-security-policy"]
    reply = sign_in(public)
    # Chromium would block a redirect here, because Parqet redirects on to another host.
    assert "location" not in reply.headers and "Zu Parqet" in reply.text
    target = urlsplit(parqet_url(reply))
    query = {k: v[0] for k, v in parse_qs(target.query).items()}
    assert target._replace(query="").geturl() == "https://connect.parqet.com/oauth2/authorize"
    assert query["scope"] == "portfolio:read portfolio:write" and query["code_challenge_method"] == "S256"
    assert query["client_id"] == CLIENT_ID and query["state"] not in str(oauth.store.one("SELECT id FROM pending")["id"])
    callback = "/oauth/parqet/callback"
    assert public.get(callback, params={"code": "good", "state": "wrong"}).status_code == 403
    cookies = dict(public.cookies)
    public.cookies.clear()
    assert public.get(callback, params={"code": "good", "state": query["state"]}).status_code == 403
    public.cookies.update(cookies)
    done = public.get(callback, params={"code": "good", "state": query["state"]})
    assert done.status_code == 200 and "14 Tools" in done.text and "SECRET" not in done.text
    public.cookies.update(cookies)
    assert public.get(callback, params={"code": "good", "state": query["state"]}).status_code == 403
    assert parqet.pair == 1
    assert "mcp:write" in sign_in(public, "status", "").text
    assert parqet_url(sign_in(public, "connect", ""))  # the client ID is remembered
    assert "Getrennt" in sign_in(public, "disconnect", "").text and not oauth.parqet.connected
    assert oauth.store.one("SELECT 1 FROM settings WHERE name='parqet_connection'") is None


def test_sign_in_needs_the_owner(apps, parqet):
    lan, public, _ = apps
    assert sign_in(public, password="wrong").status_code == 403
    csrf = re.search(r'value="([^"]+)"', public.get("/oauth/parqet").text).group(1)
    form = {"csrf": csrf, "username": "owner", "password": PASSWORD, "client_id": CLIENT_ID, "action": "connect"}
    assert public.post("/oauth/parqet", data=form, headers={"Origin": "https://evil.example"}).status_code == 403
    assert public.post("/oauth/parqet", data={**form, "csrf": "x"}, headers={"Origin": BASE}).status_code == 403
    assert sign_in(public, client_id="nonsense").status_code == 400
    assert lan.get("/oauth/parqet").status_code == 404 and parqet.pair == 0


def test_repository_names_no_parqet_tool_outside_the_tests():
    for module in (listeners, pp):
        source = open(module.__file__, encoding="utf-8").read()
        assert not re.search(r"parqet_(get|add|delete|create|list|query|faq|help)", source)


# ------------------------------------------------------------------ OpenClaw: the existing token as a mcp:read grant


@pytest.fixture
def openclaw(config, parqet):
    from dataclasses import replace
    from starlette.testclient import TestClient
    from test_oauth import CLIENT, META, create_apps, mcp
    secret = "openclaw-token-" + "x" * 32
    lan, external, oauth = create_apps(mcp, replace(config, openclaw_search_token=secret))
    oauth.store.cache_client(CLIENT, META)
    with TestClient(lan, base_url="http://192.168.1.50:8000") as client:
        def request(message, session=None, token=secret):
            headers = {"Accept": "application/json, text/event-stream", "Authorization": "Bearer " + token,
                       "MCP-Protocol-Version": "2025-11-25", **({"Mcp-Session-Id": session} if session else {})}
            return client.post("/openclaw/mcp", headers=headers, json={"jsonrpc": "2.0", **message})
        start = request({"id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "openclaw", "version": "1"}}})
        session = start.headers["mcp-session-id"]
        request({"method": "notifications/initialized"}, session)

        def names():
            return {t["name"] for t in rpc_response(request({"id": 2, "method": "tools/list"}, session))["result"]["tools"]}

        def use(name, arguments=None):
            return rpc_response(request({"id": 3, "method": "tools/call", "params": {
                "name": name, "arguments": arguments or {}}}, session))

        async def link():
            await oauth.parqet.connect(CLIENT_ID, "good", "v" * 64, BASE + "/oauth/parqet/callback")
        yield names, use, lambda: asyncio.run(link()), request
    oauth.store.close()


def test_openclaw_reads_parqet_and_nothing_else_changes(openclaw, parqet):
    names, use, link, request = openclaw
    assert names() == {"web_search", "web_fetch"}
    link()
    assert names() == {"web_search", "web_fetch"} | {"parqet_" + n for n in READS}
    assert use("parqet_query_portfolio", {"a": 1})["result"] == RESULT
    for name in ["parqet_" + n for n in WRITES] + ["parqet_unknown"]:
        refused = use(name)["result"]
        assert refused["isError"] and "mcp:write" in refused["content"][0]["text"]
    assert [c[0] for c in parqet.calls] == ["parqet_query_portfolio"]
    for name in ("openclaw_status", "openclaw_cron_list", "openclaw_cron_add", "openrouter_get", "worker_status",
                 "worker_config_get", "openclaw_topics_get", "web_search_multi", "current_time", "openportfolio_overview",
                 "openportfolio_operation_prepare"):
        assert "restricted" in use(name)["result"]["content"][0]["text"], name
    assert request({"id": 4, "method": "tools/list"}, token="wrong" * 8).status_code == 401


def test_openclaw_gets_openportfolio_reads_only_as_an_allowlisted_operator(openclaw, monkeypatch, tmp_path):
    names, use, _, _ = openclaw
    key = tmp_path / "read.token"
    key.write_text("opk_" + "R" * 43)
    key.chmod(0o600)
    monkeypatch.setenv("OPENPORTFOLIO_URL", "https://openportfolio.example.test")
    monkeypatch.setenv("OPENPORTFOLIO_READ_TOKEN_FILE", str(key))
    monkeypatch.setenv("OPENPORTFOLIO_OPERATORS", "a" * 64)
    assert names() == {"web_search", "web_fetch"}
    monkeypatch.setenv("OPENPORTFOLIO_OPERATORS", listeners.OPENCLAW_OWNER)
    writes = listeners.OPENPORTFOLIO_TOOLS & listeners.WRITE_TOOLS
    assert names() == {"web_search", "web_fetch"} | (listeners.OPENPORTFOLIO_TOOLS - writes)
    for name in writes:
        assert use(name)["result"]["isError"]
