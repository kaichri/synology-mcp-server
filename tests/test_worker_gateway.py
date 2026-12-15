"""Worker MCP gateway: internal order identity, refusal before any call, and LAN isolation."""
import asyncio
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

import listeners
import worker_client
from worker_client import Fault, cause_of, order_id
from test_oauth import apps, config, initialize, password_hash, rpc_response, tokens, tools_list

ACTOR = "a" * 64
URL = "http://worker-mcp:8080/mcp"


def arguments(**changes):
    order = {"task": "draft a test", "context": "", "request_id": "", "data_class": "synthetic",
             "cloud_allowed": False, "timeout_ms": 60000, "max_output_tokens": 2000, "format": "text",
             "fresh": False}
    order.update(changes)
    return order


def arguments_without_data_class(**changes):
    order = arguments(**changes)
    order.pop("data_class", None)
    return order


def secret(tmp_path, value="w" * 40, mode=0o600):
    path = tmp_path / "worker-mcp-token.txt"
    path.write_text(value + "\n", encoding="utf-8")
    os.chmod(path, mode)
    return path


class Upstream:
    """Stands in for the MCP client transport and counts every real connection attempt."""

    def __init__(self, text=None, error=None):
        self.attempts = []
        self.client_kwargs = []
        self.calls = []
        self.text = text
        self.error = error
        self.properties = {}
        self.session = self

    def transport(self, url, http_client=None):
        self.attempts.append(url)
        return self

    def client(self, transport, **kwargs):
        self.client_kwargs.append(kwargs)
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def list_tools(self):
        tool = SimpleNamespace(name="worker_execute", input_schema={"properties": self.properties})
        return SimpleNamespace(tools=[tool])

    async def call_tool(self, name, order):
        self.calls.append((name, order))
        if self.error is not None:
            raise self.error
        payload = {"status": "ok", "request_id": order["request_id"], "result": "draft", "attempts": 1,
                   "result_status": "complete", "finish_reason": "stop", "provider_dispatch": "sent"}
        block = type("Block", (), {"type": "text", "text": self.text or json.dumps(payload)})()
        return type("Result", (), {"content": [block], "is_error": False})()


def wire(monkeypatch, tmp_path, fake, deadline="120"):
    monkeypatch.setenv("WORKER_MCP_URL", URL)
    monkeypatch.setenv("WORKER_MCP_TOKEN_FILE", str(secret(tmp_path)))
    monkeypatch.setenv("WORKER_MCP_COOLDOWN_SECONDS", "30")
    monkeypatch.setenv("WORKER_MCP_DEADLINE_SECONDS", deadline)
    monkeypatch.setenv("WORKER_MCP_MAX_TIMEOUT_MS", "60000")
    monkeypatch.setenv("WORKER_MCP_MAX_OUTPUT_TOKENS", "4096")
    monkeypatch.delenv("WORKER_MCP_REASONING_EFFORTS", raising=False)
    monkeypatch.setattr(worker_client, "_blocked_until", 0.0)
    real_client = worker_client.httpx2.AsyncClient

    def client_factory(**kwargs):
        fake.client_kwargs.append(kwargs)
        return real_client(**kwargs)

    monkeypatch.setattr(worker_client, "streamable_http_client", fake.transport)
    monkeypatch.setattr(worker_client, "Client", fake.client)
    monkeypatch.setattr(worker_client.httpx2, "AsyncClient", client_factory)


@pytest.fixture
def upstream(monkeypatch, tmp_path):
    fake = Upstream()
    wire(monkeypatch, tmp_path, fake)
    marker = worker_client.actor.set(ACTOR)
    try:
        yield fake
    finally:
        worker_client.actor.reset(marker)


def dispatched(**changes):
    order = arguments(**changes)

    async def call():
        return await worker_client.dispatch(lambda: worker_client.execute(**order))

    return asyncio.run(call())


def test_cause_names_the_failure_without_leaking_the_endpoint():
    assert cause_of(ConnectionRefusedError("http://user:secret@worker:8080/mcp failed")) == "ConnectionRefusedError"
    nested = ExceptionGroup("wrapped", [TimeoutError("read timeout on http://worker:8080/mcp")])
    assert cause_of(nested) == "TimeoutError"
    response = type("Response", (), {"status_code": 401})()
    assert cause_of(RuntimeError("unauthorized")) == "RuntimeError"
    assert cause_of(type("Boom", (RuntimeError,), {"response": response})("401")) == "Boom(HTTP 401)"


def test_order_id_is_deterministic_per_authenticated_caller():
    payload = {"request_id": "", "task": "same task"}
    assert order_id(ACTOR, "", False, payload) == order_id(ACTOR, "", False, payload)
    assert order_id(ACTOR, "", False, payload) != order_id("b" * 64, "", False, payload)
    assert order_id(ACTOR, "client-order-1", False, payload) == order_id(ACTOR, "client-order-1", False, payload)
    assert order_id(ACTOR, "client-order-1", False, payload) != order_id("b" * 64, "client-order-1", False, payload)
    assert order_id(ACTOR, "client-order-1", False, payload) != order_id(ACTOR, "client-order-2", False, payload)
    assert len(order_id(ACTOR, "", True, payload)) == 33
    assert order_id(ACTOR, "", True, payload) != order_id(ACTOR, "", True, payload)


def test_missing_configuration_leaves_every_other_tool_alone(monkeypatch):
    monkeypatch.delenv("WORKER_MCP_URL", raising=False)
    assert worker_client.from_env() is None


@pytest.mark.parametrize("url", ["ftp://worker:8080/mcp", "http://user:pw@worker:8080/mcp",
                                 "http://worker:8080/mcp?debug=1", "not-a-url"])
def test_url_validation(url, monkeypatch, tmp_path):
    monkeypatch.setenv("WORKER_MCP_URL", url)
    monkeypatch.setenv("WORKER_MCP_TOKEN_FILE", str(secret(tmp_path)))
    with pytest.raises(Fault) as fault:
        worker_client.from_env()
    assert fault.value.code == "CONFIG"


@pytest.mark.skipif(os.name == "nt", reason="NTFS has no POSIX permission bits")
@pytest.mark.parametrize("mode", [0o644, 0o604])
def test_group_and_world_readable_token_is_refused(mode, monkeypatch, tmp_path):
    monkeypatch.setenv("WORKER_MCP_URL", URL)
    monkeypatch.setenv("WORKER_MCP_TOKEN_FILE", str(secret(tmp_path, mode=mode)))
    with pytest.raises(Fault) as fault:
        worker_client.from_env()
    assert fault.value.code == "SECRET_MODE"


def test_symlink_and_short_token_are_refused(monkeypatch, tmp_path):
    monkeypatch.setenv("WORKER_MCP_URL", URL)
    target = secret(tmp_path)
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks need privileges on this host")
    monkeypatch.setenv("WORKER_MCP_TOKEN_FILE", str(link))
    with pytest.raises(Fault) as fault:
        worker_client.from_env()
    assert fault.value.code == "SECRET_MODE"
    monkeypatch.setenv("WORKER_MCP_TOKEN_FILE", str(secret(tmp_path, value="short")))
    with pytest.raises(Fault) as fault:
        worker_client.from_env()
    assert fault.value.code == "SECRET_FORMAT"


@pytest.mark.parametrize(("changes", "code"), [
    ({"task": ""}, "TASK_TOO_LARGE"),
    ({"task": "x" * 8001}, "TASK_TOO_LARGE"),
    ({"task": "ä" * 4001}, "TASK_TOO_LARGE"),
    ({"context": "y" * 16001}, "CONTEXT_TOO_LARGE"),
    ({"data_class": "secret"}, "DATA_CLASS"),
    ({"format": "yaml"}, "FORMAT"),
    ({"timeout_ms": 0}, "TIMEOUT_LIMIT"),
    ({"timeout_ms": 61000}, "TIMEOUT_LIMIT"),
    ({"max_output_tokens": 4097}, "OUTPUT_LIMIT"),
])
def test_refused_before_any_connection(upstream, changes, code):
    with pytest.raises(Fault) as fault:
        asyncio.run(worker_client.execute(**arguments(**changes)))
    assert fault.value.code == code
    assert upstream.attempts == []


def test_actor_is_required(monkeypatch, tmp_path):
    fake = Upstream()
    wire(monkeypatch, tmp_path, fake)
    with pytest.raises(Fault) as fault:
        asyncio.run(worker_client.execute(**arguments()))
    assert fault.value.code == "OAUTH"
    assert fake.attempts == []


def test_one_attempt_with_bearer_token_and_derived_order(upstream):
    result = asyncio.run(worker_client.execute(**arguments(request_id="client-order-9")))
    assert result["ok"] is True and result["worker"]["status"] == "ok"
    assert upstream.attempts == [URL]
    name, order = upstream.calls[0]
    assert name == "worker_execute"
    assert order["request_id"] == order_id(ACTOR, "client-order-9", False, {
        "request_id": "", "task": "draft a test", "data_class": "synthetic", "cloud_allowed": False,
        "timeout_ms": 60000, "max_output_tokens": 2000, "format": "text"})
    assert "context" not in order and order["max_output_tokens"] == 2000
    token = Path(os.environ["WORKER_MCP_TOKEN_FILE"]).read_text().strip()
    assert upstream.client_kwargs[0]["headers"] == {"Authorization": "Bearer " + token}
    assert upstream.client_kwargs[0]["trust_env"] is False
    assert upstream.client_kwargs[0]["follow_redirects"] is False
    assert token not in json.dumps(result)


def test_one_answer_is_returned_without_a_second_attempt(upstream):
    result = dispatched()
    assert result["ok"] is True and result["worker"]["result"] == "draft"
    assert len(upstream.attempts) == 1 and len(upstream.calls) == 1


def test_unreachable_worker_cools_down_without_retrying(upstream):
    upstream.error = ConnectionRefusedError("connection refused")
    first = dispatched()
    assert first["ok"] is False and first["error"]["code"] == "UNAVAILABLE"
    assert first["error"]["worker_dispatch"] == "possibly_sent"
    assert "may have reached Worker MCP" in first["error"]["detail"]
    assert "do not resend" in first["error"]["detail"].lower()
    assert 0 < first["error"]["retry_after_ms"] <= 30000
    second = dispatched()
    assert second["error"]["code"] == "UNAVAILABLE"
    assert second["error"]["worker_dispatch"] == "not_sent"
    assert len(upstream.attempts) == 1


def test_timeout_never_retries_and_keeps_the_route_open(monkeypatch, tmp_path):
    fake = Upstream()

    async def slow(name, order):
        await asyncio.sleep(6.5)

    fake.call_tool = slow
    wire(monkeypatch, tmp_path, fake, deadline="5")
    marker = worker_client.actor.set(ACTOR)
    try:
        result = dispatched(timeout_ms=3000)
    finally:
        worker_client.actor.reset(marker)
    assert result["error"]["code"] == "TIMEOUT"
    assert result["error"]["worker_dispatch"] == "possibly_sent"
    assert len(fake.attempts) == 1
    assert worker_client._blocked_until == 0.0


def test_deadline_unwind_error_is_still_a_timeout(monkeypatch, tmp_path):
    fake = Upstream()

    async def broken_on_cancel(name, order):
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            raise RuntimeError("transport broke while unwinding") from None

    fake.call_tool = broken_on_cancel
    wire(monkeypatch, tmp_path, fake, deadline="5")
    real_from_env = worker_client.from_env

    def fast_env():
        cfg = real_from_env()
        return worker_client.Config(cfg.url, cfg.token, cfg.connect, cfg.cooldown,
                                    worker_client.Limits(0.5, 60000, 4096, cfg.limits.reasoning_efforts))

    monkeypatch.setattr(worker_client, "from_env", fast_env)
    marker = worker_client.actor.set(ACTOR)
    try:
        result = dispatched()
    finally:
        worker_client.actor.reset(marker)
    assert result["error"]["code"] == "TIMEOUT"
    assert result["error"]["worker_dispatch"] == "possibly_sent"
    assert "do not resend" in result["error"]["detail"].lower()
    assert len(fake.attempts) == 1
    assert worker_client._blocked_until == 0.0


def test_cancellation_propagates_without_cooldown(upstream):
    upstream.error = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(worker_client.execute(**arguments()))
    assert worker_client._blocked_until == 0.0


@pytest.mark.parametrize("text", ["not json", json.dumps(["a", "list"]),
                                  json.dumps({"status": "ok", "echo": "w" * 40})])
def test_unusable_or_leaking_answer_is_rejected(upstream, text):
    upstream.text = text
    result = dispatched()
    assert result["error"]["code"] == ("REDACTED" if "echo" in text else "RESPONSE")
    assert result["error"]["worker_dispatch"] == "sent"


@pytest.mark.parametrize(("payload", "quality", "reason"), [
    ({"status": "error", "result_status": "truncated", "finish_reason": "length"}, "truncated", "length"),
    ({"status": "error", "result_status": "invalid", "finish_reason": "stop"}, "invalid", "stop"),
    ({"status": "error", "result_status": "unconfirmed"}, "unconfirmed", None),
    ({"status": "ok", "result": "partial",
      "uncertainties": ["output truncated at max_output_tokens"]}, "truncated", "length"),
    ({"status": "ok", "result": "legacy"}, "unconfirmed", None),
])
def test_gateway_preserves_result_quality_without_retry(upstream, payload, quality, reason):
    upstream.text = json.dumps({**payload, "usage": {"output_tokens": 12}})
    result = dispatched()
    assert result["ok"] is False
    assert result["worker"]["status"] == "error"
    assert result["worker"]["result_status"] == quality
    assert result["worker"].get("finish_reason") == reason
    assert result["worker"]["usage"]["output_tokens"] == 12
    assert "result" not in result["worker"]
    assert len(upstream.calls) == 1


def test_local_limit_rejection_sends_nothing(upstream):
    assert dispatched(max_output_tokens=4097)["error"]["worker_dispatch"] == "not_sent"
    assert upstream.attempts == []


def test_omitted_data_class_is_not_fabricated_and_keeps_the_legacy_identity(upstream):
    order = arguments_without_data_class(request_id="client-order-omitted", cloud_allowed=True)
    order["data_class"] = None  # what the gateway passes when the caller omitted the field

    async def call():
        return await worker_client.dispatch(lambda: worker_client.execute(**order))

    result = asyncio.run(call())
    assert result["ok"] is True
    _, sent = upstream.calls[-1]
    assert "data_class" not in sent
    assert sent["cloud_allowed"] is True
    # Worker normalizes an omitted class to synthetic without marking it explicit;
    # the replay identity stays the historical one that carried the old default.
    legacy_identity = {"request_id": "", "task": "draft a test", "data_class": "synthetic",
                       "cloud_allowed": True, "timeout_ms": 60000, "max_output_tokens": 2000,
                       "format": "text"}
    assert sent["request_id"] == order_id(ACTOR, "client-order-omitted", False, legacy_identity)


@pytest.mark.parametrize(("data_class", "cloud_allowed"), [("synthetic", False), ("approved", True)])
def test_explicit_data_class_and_cloud_consent_reach_the_worker_unmodified(upstream, data_class, cloud_allowed):
    assert dispatched(data_class=data_class, cloud_allowed=cloud_allowed)["ok"] is True
    _, sent = upstream.calls[-1]
    assert sent["data_class"] == data_class
    assert sent["cloud_allowed"] is cloud_allowed


@pytest.mark.parametrize(("changes", "code"), [
    ({"data_class": "secret"}, "DATA_CLASS"),
    ({"data_class": ""}, "DATA_CLASS"),
    ({"data_class": 7}, "DATA_CLASS"),
    ({"cloud_allowed": "true"}, "CLOUD_ALLOWED"),
    ({"cloud_allowed": 1}, "CLOUD_ALLOWED"),
])
def test_invalid_cloud_consent_is_refused_before_any_connection(upstream, changes, code):
    with pytest.raises(Fault) as fault:
        asyncio.run(worker_client.execute(**arguments(**changes)))
    assert fault.value.code == code
    assert upstream.attempts == []


def test_advertised_schema_never_defaults_an_explicit_data_class(monkeypatch):
    monkeypatch.delenv("WORKER_MCP_REASONING_EFFORTS", raising=False)
    schema = {"properties": {
        "timeout_ms": {"type": "integer"}, "max_output_tokens": {"type": "integer"},
        "format": {"type": "string"},
        "data_class": {"anyOf": [{"type": "string"}, {"type": "null"}], "default": None},
        "cloud_allowed": {"type": "boolean", "default": False},
        "task": {"type": "string"}, "context": {"type": "string"},
    }}
    props = worker_client.advertised_schema(schema)["properties"]
    assert props["data_class"]["type"] == "string"
    assert props["data_class"]["enum"] == ["approved", "synthetic"]
    assert "default" not in props["data_class"]
    assert props["cloud_allowed"]["default"] is False
    # The Worker schema itself advertises a synthetic default; the gateway
    # must not copy it into the client-facing contract as an explicit default.
    live = worker_client.advertised_schema(schema, {"data_class": {"type": "string", "default": "synthetic",
                                                                   "enum": ["approved", "synthetic"]}})["properties"]
    assert "default" not in live["data_class"]


# ---------------------------------------------------------------- listener boundary


def session(client, token=None, **extra):
    response = initialize(client, token, **extra)
    assert "result" in rpc_response(response)
    headers = {"Accept": "application/json, text/event-stream", "Mcp-Protocol-Version": "2025-11-25",
               "Mcp-Session-Id": response.headers["mcp-session-id"]}
    if token:
        headers["Authorization"] = "Bearer " + token
    headers.update(extra)
    assert client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                       headers=headers).status_code == 202
    return headers


def rpc(client, params, token=None, **extra):
    response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": params},
                           headers=session(client, token, **extra))
    assert response.status_code == 200, response.text
    return rpc_response(response)["result"]


def test_worker_tool_is_hidden_on_lan_and_write_scoped_outside(apps):
    lan, public = apps[0], apps[1]
    lan_tools, _ = tools_list(lan)
    normal = tokens(public, scope="mcp:read mcp:write offline_access")["access_token"]
    admin = tokens(public, scope="mcp:read mcp:admin:read mcp:admin:write offline_access")["access_token"]
    normal_tools, _ = tools_list(public, normal)
    public_tools, _ = tools_list(public, admin)
    normal_names = {tool["name"] for tool in normal_tools}
    names = [tool["name"] for tool in public_tools]
    assert "worker_execute" in names and "worker_execute" not in [tool["name"] for tool in lan_tools]
    worker = [tool for tool in public_tools if tool["name"] == "worker_execute"][0]
    assert worker["securitySchemes"] == [{"type": "oauth2", "scopes": ["mcp:write"]}]
    for name, scope in [("worker_status", "mcp:read"),
                        ("worker_providers_list", "mcp:admin:read"),
                        ("worker_config_get", "mcp:admin:read"),
                        ("worker_usage_get", "mcp:admin:read"),
                        ("worker_history", "mcp:admin:read"),
                        ("worker_provider_update", "mcp:admin:write"),
                        ("worker_config_update", "mcp:admin:write")]:
        assert name in names and name not in [tool["name"] for tool in lan_tools]
        tool = [tool for tool in public_tools if tool["name"] == name][0]
        assert tool["securitySchemes"] == [{"type": "oauth2", "scopes": [scope]}]
    # A normal master grant sees only execute and the bounded precheck among
    # the Worker tools; all administrative tools stay hidden and unauthorized.
    assert {"worker_execute", "worker_status"} <= normal_names
    assert not (normal_names & (listeners.ADMIN_READ_TOOLS | listeners.ADMIN_WRITE_TOOLS))
    assert {"worker_execute", "worker_provider_update", "worker_config_update"} <= listeners.WRITE_TOOLS


def test_lan_call_is_refused_server_side(apps):
    result = rpc(apps[0], {"name": "worker_execute", "arguments": arguments()})
    assert result["isError"] is True
    assert "authenticated OAuth listener" in result["content"][0]["text"]


def test_public_call_requires_write_scope(apps):
    public = apps[1]
    result = rpc(public, {"name": "worker_execute", "arguments": arguments()},
                 tokens(public, scope="mcp:read")["access_token"])
    assert result["isError"] is True
    assert result["content"][0]["text"] == "mcp:write scope is required"
    assert 'scope="mcp:write"' in result["_meta"]["mcp/www_authenticate"][0]


def test_write_scope_without_worker_configuration_keeps_ck_working(apps, monkeypatch):
    monkeypatch.delenv("WORKER_MCP_URL", raising=False)
    public = apps[1]
    token = tokens(public, scope="mcp:read mcp:write")["access_token"]
    result = rpc(public, {"name": "worker_execute", "arguments": arguments()}, token)
    assert result["isError"] is False
    assert json.loads(result["content"][0]["text"])["error"]["code"] == "NOT_CONFIGURED"
    assert rpc(public, {"name": "current_time", "arguments": {}}, token)["isError"] is False


def test_gateway_negotiates_limits_and_omits_unspecified_effort(upstream, monkeypatch):
    monkeypatch.setenv("WORKER_MCP_MAX_OUTPUT_TOKENS", "16384")
    upstream.properties = {"max_output_tokens": {"maximum": 8192}, "timeout_ms": {"maximum": 30000}}
    assert dispatched(max_output_tokens=16384, timeout_ms=None)["error"] == {
        "code": "OUTPUT_LIMIT", "worker_dispatch": "not_sent", "field": "max_output_tokens",
        "minimum": 1, "maximum": 8192, "detail": "The order was refused before it reached Worker MCP.",
    }
    assert upstream.calls == []
    assert dispatched(timeout_ms=30001, max_output_tokens=None)["error"]["maximum"] == 30000
    assert upstream.calls == []
    assert dispatched(timeout_ms=None, max_output_tokens=None)["ok"]
    sent = upstream.calls[0][1]
    assert (sent["timeout_ms"], sent["max_output_tokens"]) == (30000, 2000)
    assert "reasoning_effort" not in sent


def test_gateway_reaches_16k_with_new_worker_and_rejects_above(upstream, monkeypatch):
    monkeypatch.setenv("WORKER_MCP_MAX_OUTPUT_TOKENS", "16384")
    upstream.properties = {"max_output_tokens": {"maximum": 16384}}
    assert dispatched(max_output_tokens=16384)["ok"]
    assert upstream.calls[0][1]["max_output_tokens"] == 16384
    assert dispatched(max_output_tokens=16385)["error"]["maximum"] == 16384
    assert len(upstream.calls) == 1


def test_existing_lower_gateway_cap_keeps_omission_usable(upstream, monkeypatch):
    monkeypatch.setenv("WORKER_MCP_MAX_OUTPUT_TOKENS", "1000")
    assert dispatched(max_output_tokens=None)["ok"]
    assert upstream.calls[0][1]["max_output_tokens"] == 1000
    assert dispatched(max_output_tokens=2000)["error"]["maximum"] == 1000
    assert len(upstream.calls) == 1


def test_reasoning_requires_both_gateway_and_upstream_support(upstream, monkeypatch):
    monkeypatch.setenv("WORKER_MCP_REASONING_EFFORTS", "low,high")
    assert dispatched(reasoning_effort="low")["error"]["allowed"] == []
    assert upstream.calls == []
    upstream.properties = {"reasoning_effort": {"enum": ["low", "none"]}}
    assert dispatched(reasoning_effort="low")["ok"]
    assert upstream.calls[0][1]["reasoning_effort"] == "low"
    assert dispatched(reasoning_effort="high")["error"]["allowed"] == ["low"]
    assert len(upstream.calls) == 1
@pytest.mark.parametrize(("prop", "expected"), [
    ({}, 2000),
    ({"maximum": 16384, "default": True}, 2000),
    ({"maximum": 16384, "default": 16385}, 2000),
    ({"maximum": 16384, "default": 8192}, 8192),
    ({"maximum": 1024, "default": 2048}, 1024),
])
def test_discovery_and_dispatch_share_budget_default(upstream, monkeypatch, prop, expected):
    monkeypatch.setenv("WORKER_MCP_MAX_OUTPUT_TOKENS", "16384")
    upstream.properties = {"max_output_tokens": prop}
    schema = {"properties": {key: {} for key in ("timeout_ms", "max_output_tokens", "format", "data_class", "task", "context")}}
    live = worker_client.advertised_schema(schema, upstream.properties)["properties"]
    assert live["max_output_tokens"]["default"] == expected
    assert dispatched(max_output_tokens=None)["ok"]
    assert upstream.calls[-1][1]["max_output_tokens"] == expected
    assert dispatched(max_output_tokens=700)["ok"]
    assert upstream.calls[-1][1]["max_output_tokens"] == 700


def test_implicit_budget_migration_keeps_legacy_order_identity(upstream, monkeypatch):
    monkeypatch.setenv("WORKER_MCP_MAX_OUTPUT_TOKENS", "16384")
    assert dispatched(timeout_ms=None, max_output_tokens=None)["ok"]
    old_order = upstream.calls[-1][1]
    upstream.properties = {"max_output_tokens": {"maximum": 16384, "default": 8192}}
    assert dispatched(timeout_ms=None, max_output_tokens=None)["ok"]
    new_order = upstream.calls[-1][1]
    assert old_order["request_id"] == new_order["request_id"]
    assert (old_order["max_output_tokens"], new_order["max_output_tokens"]) == (2000, 8192)
    assert dispatched(request_id="explicit-new-id", max_output_tokens=8192)["ok"]
    assert upstream.calls[-1][1]["request_id"] != old_order["request_id"]
