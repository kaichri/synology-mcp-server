"""WP9a.1 (M2): no sensitive canary may reach any formatted log output.

Synthetic values and local mocks only. Every scenario runs at INFO and DEBUG and
inspects the text the configured handlers actually wrote (an in-memory root
handler with a traceback-formatting Formatter plus everything on stderr),
not single logging calls.
"""
import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time

import httpx
import pytest
from mcp import Client
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from starlette.applications import Starlette
from starlette.testclient import TestClient
import uvicorn
from uvicorn.lifespan.on import LifespanOn

import exa_provider as exa
import listeners
import server
from test_oauth import BASE, CLIENT, META, apps, auth_params, config, initialize, password_hash, rpc_response, tokens, tools_list  # noqa: F401

M = "wp9a1-canary-7c1e-"
KEY = M + "api-key"
QUERY = M + "query"
DOMAIN = M + "domain.invalid"
URL_A = f"https://{DOMAIN}/{M}url-a"
URL_B = f"https://{DOMAIN}/{M}url-b"
CONTENT = M + "page-content"
PROVIDER_ERROR = M + "provider-error"
SESSION = M + "session-"
ENDPOINT = M + "endpoint"
STATE = M + "oauth-state"
SECRET = M + "client-secret"
FORBIDDEN = [KEY, QUERY, DOMAIN, URL_A, URL_B, CONTENT, PROVIDER_ERROR, SESSION, ENDPOINT, STATE, SECRET, M]
NAMED = [*listeners._SANITIZED_LOGGERS, "uvicorn.error"]


def _snapshot():
    return {name: (lg.level, lg.propagate, lg.handlers[:], lg.filters[:])
            for name in NAMED for lg in [logging.getLogger(name)]}


def _restore(saved):
    for name, (level, propagate, handlers, filters) in saved.items():
        lg = logging.getLogger(name)
        lg.setLevel(level)
        lg.propagate = propagate
        lg.handlers[:] = handlers
        lg.filters[:] = filters


def _unsafe_defaults():
    for name in NAMED:
        lg = logging.getLogger(name)
        lg.setLevel(logging.NOTSET)
        lg.propagate = True
        lg.handlers[:] = []
        lg.filters[:] = []


class Capture:
    def __init__(self, capfd, level, safe):
        self.capfd, self.level, self.safe = capfd, level, safe
        self.stream = io.StringIO()

    def __enter__(self):
        self.saved = _snapshot()
        root = logging.getLogger()
        self.root_level = root.level
        self.handlers = [logging.StreamHandler(self.stream), logging.StreamHandler(sys.stderr)]
        for handler in self.handlers:
            handler.setFormatter(logging.Formatter("%(levelname)s:%(name)s:%(message)s"))
            root.addHandler(handler)
        root.setLevel(self.level)
        _unsafe_defaults()
        if self.safe:
            listeners.install_log_safety()
        self.capfd.readouterr()
        return self

    def text(self):
        for handler in self.handlers:
            handler.flush()
        streams = self.capfd.readouterr()
        return self.stream.getvalue() + streams.out + streams.err

    def __exit__(self, *exc):
        root = logging.getLogger()
        for handler in self.handlers:
            root.removeHandler(handler)
        root.setLevel(self.root_level)
        _restore(self.saved)


@pytest.fixture(params=["INFO", "DEBUG"])
def level(request):
    return request.param


def assert_clean(text, *extra):
    leaked = [value for value in (*FORBIDDEN, *extra) if value and value in text]
    assert not leaked, leaked
    assert "Traceback (most recent call last)" not in text


# ---------------------------------------------------------------- remote MCP mock

class RemoteMock(BaseHTTPRequestHandler):
    sessions = 0

    def log_message(self, *_):
        pass

    def send(self, code, payload=b"", session=None):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if session:
            self.send_header("Mcp-Session-Id", session)
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def do_GET(self):
        self.send(405)

    def do_DELETE(self):
        self.send(200)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method, rid = body["method"], body.get("id")
        if method == "initialize":
            RemoteMock.sessions += 1
            return self.send(200, {"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": body["params"]["protocolVersion"], "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock", "version": "1"}}}, SESSION + str(RemoteMock.sessions))
        if method.startswith("notifications/"):
            return self.send(202)
        if method == "server/discover":
            return self.send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "nope"}})
        if method == "tools/list":
            result = {"tools": [{"name": n, "inputSchema": {"type": "object"}} for n in ("web_search_exa", "web_fetch_exa")]}
        elif method == "tools/call":
            name, args = body["params"]["name"], body["params"]["arguments"]
            marker = args.get("query") or args["urls"][0]
            if marker.endswith("-cancel"):
                time.sleep(.65)
            if name == "web_search_exa":
                text = json.dumps({"results": [{"url": URL_A, "title": "T", "text": CONTENT}]})
            else:
                text = json.dumps({"results": [{"url": u, "title": "T", "text": CONTENT} for u in args["urls"]]})
            result = {"content": [{"type": "text", "text": text}], "isError": False}
            if marker.endswith("-error"):
                result = {"content": [{"type": "text", "text": PROVIDER_ERROR}], "isError": True}
            if marker.endswith("-invalid"):
                result = {"content": [{"type": "text", "text": "{" + PROVIDER_ERROR}], "isError": False}
        else:
            result = {}
        self.send(200, {"jsonrpc": "2.0", "id": rid, "result": result})


@pytest.fixture(scope="module")
def remote_url():
    mock = ThreadingHTTPServer(("127.0.0.1", 0), RemoteMock)
    threading.Thread(target=mock.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{mock.server_port}/mcp?test={ENDPOINT}"
    mock.shutdown()


async def direct_handler(request):
    body = json.loads(request.content)
    ask = body.get("query") or body["urls"][0]
    assert request.headers["x-api-key"] == KEY
    if ask.endswith("-cancel"):
        await asyncio.sleep(5)
    if ask.endswith("-timeout"):
        raise httpx.ReadTimeout(PROVIDER_ERROR, request=request)
    if ask.endswith("-rate"):
        return httpx.Response(429, json={"error": PROVIDER_ERROR})
    if ask.endswith("-server"):
        return httpx.Response(500, text=PROVIDER_ERROR)
    if ask.endswith("-malformed"):
        return httpx.Response(200, content=b"{" + PROVIDER_ERROR.encode())
    urls = body.get("urls") or [URL_A]
    return httpx.Response(200, json={"results": [{"url": u, "title": "T", "text": CONTENT, "id": u} for u in urls]})


def use_router(monkeypatch, mode, remote_url):
    async def remote(name, args):
        return await server.call_mcp(remote_url, name, args)

    def router():
        return exa.ExaRouter(exa.Config(KEY, mode, rate_cooldown=1), exa.RemoteExaMcpProvider(remote, KEY),
                             direct=exa.DirectExaApiProvider(KEY, transport=httpx.MockTransport(direct_handler)),
                             circuit=exa.CircuitBreaker())
    monkeypatch.setattr(server, "_exa_router", router)


def stable(value):
    return re.sub(r'"(fetched_at|retrieved_at|searched_at)": "[^"]*"', r'"\1": "-"', value)


async def cancel(coro):
    task = asyncio.create_task(coro)
    await asyncio.sleep(.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def search_and_fetch_cases():
    results = [await server.web_search(QUERY, 2, structured=True), await server.web_fetch(URL_A),
               await server.web_search(QUERY + "-error"), await server.web_search(QUERY + "-invalid"),
               await server.web_fetch(URL_B + "-invalid")]
    await cancel(server.web_search(QUERY + "-cancel"))
    await cancel(server.web_fetch(URL_A + "-cancel"))
    return results


@pytest.mark.parametrize("mode", ["direct", "remote_mcp"])
def test_search_and_fetch_logs_are_canary_free_and_answers_unchanged(monkeypatch, capfd, level, mode, remote_url):
    use_router(monkeypatch, mode, remote_url)
    with Capture(capfd, level, safe=False) as raw:
        unsafe_results = asyncio.run(search_and_fetch_cases())
        unsafe_text = raw.text()
    with Capture(capfd, level, safe=True) as cap:
        results = asyncio.run(search_and_fetch_cases())
        if mode == "direct":
            results += [asyncio.run(server.web_search(QUERY + s)) for s in ("-rate", "-server", "-malformed", "-timeout")]
        text = cap.text()
    # Functional answers are identical with and without the guard (wall-clock stamps aside).
    assert [stable(v) for v in results[:5]] == [stable(v) for v in unsafe_results]
    assert URL_A in results[0] and CONTENT in results[1]
    if mode == "direct":
        assert [json.loads(v)["error"]["code"] for v in results[5:]] == [
            "EXA_RATE_LIMITED", "EXA_UNAVAILABLE", "EXA_UNAVAILABLE", "EXA_TIMEOUT"]
        assert "INFO:httpx:HTTP request POST -> 200" in text and "HTTP request POST -> 429" in text
    else:
        # Reproduction of the WP9a finding without the guard, and safe diagnostics with it.
        assert SESSION in unsafe_text and ENDPOINT in unsafe_text
        if level == "DEBUG":
            assert QUERY in unsafe_text and DOMAIN in unsafe_text
        assert "Remote MCP session established" in text
        assert "INFO:httpx2:HTTP request POST -> 200" in text and "HTTP request DELETE -> 200" in text
    assert_clean(text)


# ---------------------------------------------------------------- server SDK transport and OAuth

def test_oauth_and_sdk_session_logs_are_canary_free(apps, capfd, level):
    lan, public, oauth = apps
    with Capture(capfd, level, safe=False) as raw:
        response = initialize(lan)
        unsafe_session = response.headers["mcp-session-id"]
        unsafe_text = raw.text()
    assert unsafe_session in unsafe_text  # SDK session ID at INFO without the guard
    with Capture(capfd, level, safe=True) as cap:
        assert public.get("/oauth/authorize", params=auth_params(state=STATE)).status_code == 200
        grant = tokens(public)
        public.post("/oauth/token", data={"grant_type": "authorization_code", "client_id": CLIENT,
                                          "code": M + "bad-code", "client_secret": SECRET,
                                          "resource": BASE + "/mcp"})
        sessions = []
        for client, token in ((lan, None), (public, grant["access_token"])):
            response = initialize(client, token)
            assert response.status_code == 200
            sessions.append(response.headers["mcp-session-id"])
            headers = {"Mcp-Session-Id": sessions[-1], "MCP-Protocol-Version": "2025-11-25"}
            if token:
                headers["Authorization"] = "Bearer " + token
            assert client.delete("/mcp", headers=headers).status_code == 200
        text = cap.text()
    assert_clean(text, *sessions, grant["access_token"], grant.get("refresh_token"))
    assert "code=" not in text and "state=" not in text
    assert "MCP session created" in text and "MCP session terminated" in text
    assert "HTTP request GET -> 200" in text and "HTTP request POST -> 200" in text


def test_cimd_fetch_url_is_not_logged(capfd, level):
    with Capture(capfd, level, safe=True) as cap:
        with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=META))) as http:
            assert http.get(f"https://{DOMAIN}/client.json?state={STATE}").status_code == 200
        text = cap.text()
    assert_clean(text)
    assert "HTTP request GET -> 200" in text


# ---------------------------------------------------------------- exceptions and tracebacks

def test_tool_failures_and_tracebacks_keep_only_safe_metadata(capfd, level):
    srv = MCPServer("wp9a1")

    @srv.tool()
    def expected_failure(text: str) -> str:
        raise ToolError(PROVIDER_ERROR + text)

    @srv.tool()
    def unexpected_failure(text: str) -> str:
        raise RuntimeError(PROVIDER_ERROR + text)

    async def run():
        listeners.install_log_safety(tool.name for tool in await srv.list_tools())
        async with Client(srv) as client:
            expected = await client.call_tool("expected_failure", {"text": URL_A})
            assert expected.is_error and PROVIDER_ERROR in expected.content[0].text  # answer unchanged
            unexpected = await client.call_tool("unexpected_failure", {"text": URL_A})
            assert unexpected.is_error
            bad = await client.call_tool("expected_failure", {"text": 1})
            assert bad.is_error

    with Capture(capfd, level, safe=True) as cap:
        asyncio.run(run())
        try:
            raise ConnectionError(f"{KEY} {URL_A}")
        except ConnectionError:
            logging.getLogger("uvicorn.error").exception("Exception in ASGI application")
            logging.getLogger("mcp.server.streamable_http").exception("Error handling POST request")
            logging.getLogger("httpx").warning("unexpected %s", URL_A, exc_info=True)
        text = cap.text()
    assert_clean(text)
    assert "Tool expected_failure failed" in text
    assert "Tool unexpected_failure raised an unexpected exception [exception UnexpectedToolError at " in text
    assert "Tool expected_failure rejected arguments" in text
    assert "Exception in ASGI application [exception ConnectionError at test_wp9a1_logging_safety.py:" in text
    assert "Error handling POST request [exception ConnectionError" in text
    assert "WARNING:httpx:third-party log message suppressed [exception ConnectionError" in text


def test_guard_survives_uvicorn_dictconfig_and_is_idempotent(capfd):
    with Capture(capfd, "DEBUG", safe=True) as cap:
        uvicorn.Config(lambda *a: None, log_level="info")  # runs logging.config.dictConfig
        listeners.install_log_safety()
        listeners.install_log_safety()
        for name in listeners._SANITIZED_LOGGERS:
            lg = logging.getLogger(name)
            assert [type(h) for h in lg.handlers] == [listeners._SanitizingForwarder] and not lg.propagate
        assert "uvicorn" in listeners._SANITIZED_LOGGERS
        logging.getLogger("uvicorn.error").error("failed for %s", URL_A)
        logging.getLogger("mcp.server.streamable_http_manager").info(f"Created new transport with session ID: {SESSION}x")
        logging.getLogger("mcp.client.streamable_http").debug(f"Sending client message: {QUERY}")
        logging.getLogger("httpcore.http11").debug(f"send_request_headers {KEY}")
        logging.getLogger("sse_starlette.sse").debug("chunk: %s", CONTENT)
        logging.getLogger("listeners").info("own diagnostics stay")
        text = cap.text()
    assert_clean(text)
    assert "INFO:mcp.server.streamable_http_manager:MCP session created" in text
    assert "own diagnostics stay" in text


def test_serve_installs_the_guard_before_listening(monkeypatch, config):
    order = []
    def install(names):
        assert "web_search" in set(names)
        order.append("guard")

    monkeypatch.setattr(listeners, "install_log_safety", install)

    class Stop(Exception):
        pass

    class FakeServer:
        def __init__(self, cfg):
            self.should_exit = False

        async def serve(self):
            order.append("serve")
            raise Stop

    monkeypatch.setattr(listeners.OAuthConfig, "from_env", classmethod(lambda cls: config))
    monkeypatch.setattr(listeners.uvicorn, "Config", lambda *a, **kw: order.append("config"))
    monkeypatch.setattr(listeners.uvicorn, "Server", FakeServer)
    try:
        asyncio.run(listeners.serve(server.mcp))
    except Stop:
        pass
    assert order[:3] == ["config", "config", "guard"]


# WP9a.3a: the caller controls unknown names, but never the diagnostic vocabulary.
def test_unknown_tool_names_are_private(apps, capfd, level):
    _, public, _ = apps
    names = [DOMAIN, M + "token_123", M + "owner.password", M + "user:pass", M + "x" * 70]
    with Capture(capfd, level, safe=True) as cap:
        _, headers = tools_list(public, tokens(public, scope="mcp:read")["access_token"])
        for i, name in enumerate(names, 3):
            reply = rpc_response(public.post("/mcp", headers=headers, json={
                "jsonrpc": "2.0", "id": i, "method": "tools/call",
                "params": {"name": name, "arguments": {}},
            }))
            assert reply["result"]["isError"]
            assert name in reply["result"]["content"][0]["text"]
        assert public.delete("/mcp", headers=headers).status_code == 200
        text = cap.text()
    assert_clean(text, *names)
    assert "Tool <tool> failed" in text


def test_uvicorn_messages_and_lifespan_are_private(capfd, level):
    from contextlib import asynccontextmanager

    async def fail(phase):
        @asynccontextmanager
        async def lifespan(app):
            if phase == "shutdown":
                yield
            raise RuntimeError(KEY)

        life = LifespanOn(uvicorn.Config(Starlette(lifespan=lifespan), log_config=None))
        await life.startup()
        if phase == "shutdown":
            await life.shutdown()
        assert life.should_exit

    with Capture(capfd, level, safe=True) as cap:
        logger = logging.getLogger("uvicorn.error")
        logger.error("request failed for %s", URL_A)
        logger.error("Traceback (most recent call last):\n" + SECRET)
        logging.getLogger("uvicorn.error.child").warning("bad header %s", KEY)
        try:
            raise ValueError(KEY)
        except ValueError:
            logger.exception("request failed for %s", URL_A)
            logger.exception("Exception in ASGI application\n")
        asyncio.run(fail("startup"))
        asyncio.run(fail("shutdown"))
        text = cap.text()
    assert_clean(text)
    assert "Exception in ASGI application [exception ValueError" in text
    assert "Application startup failed" in text and "Application shutdown failed" in text


@pytest.mark.parametrize("field,value", [
    ("MCP_PUBLIC_BASE_URL", "https://example.invalid:" + KEY),
    ("MCP_ACCESS_TOKEN_SECONDS", SECRET),
    ("MCP_OAUTH_USERNAME_FILE", M + "missing-file"),
])
def test_server_startup_rejects_private_config(field, value):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MCP_", "OPENCLAW_"))}
    env.update(MCP_PUBLIC_BASE_URL=BASE, OPENCLAW_SEARCH_TOKEN_PATH="")
    env[field] = value
    result = subprocess.run([sys.executable, "server.py"], env=env, capture_output=True, timeout=20)
    assert result.returncode == 1
    assert M.encode() not in result.stdout + result.stderr
    assert b"Traceback" not in result.stderr
    assert b"MCP startup failed" in result.stderr and field.encode() in result.stderr
