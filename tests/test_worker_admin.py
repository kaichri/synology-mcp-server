"""Worker admin gateway: scoped tokens, structured refusals, audit and LAN isolation."""
import asyncio
import json
import os
from types import SimpleNamespace

import pytest

import listeners
import worker_admin
import worker_client
from test_oauth import apps, config, initialize, password_hash, rpc_response, tokens, tools_list
from test_worker_gateway import ACTOR, URL, secret, session, rpc, Upstream


class AdminUpstream(Upstream):
    """Fake upstream that answers any called tool name."""

    def __init__(self, text=None, error=None, is_error=False):
        super().__init__(text=text, error=error)
        self.is_error = is_error

    async def call_tool(self, name, order):
        self.calls.append((name, order))
        if self.error is not None:
            raise self.error
        if self.text is not None:
            payload, errored = self.text, self.is_error
        else:
            payload, errored = {"status": "ok", "worker_status": {"routes": []}}, False
        block = type("Block", (), {"type": "text", "text": json.dumps(payload) if isinstance(payload, dict) else payload})()
        return type("Result", (), {"content": [block], "is_error": errored})()


def wire_admin(monkeypatch, tmp_path, fake, read_token=True, write_token=True):
    monkeypatch.setenv("WORKER_MCP_URL", URL)
    if read_token:
        monkeypatch.setenv("WORKER_MCP_ADMIN_READ_TOKEN_FILE", str(secret(tmp_path, value="r" * 40)))
    else:
        monkeypatch.delenv("WORKER_MCP_ADMIN_READ_TOKEN_FILE", raising=False)
    if write_token:
        monkeypatch.setenv("WORKER_MCP_ADMIN_WRITE_TOKEN_FILE", str(secret(tmp_path, value="w" * 40)))
    else:
        monkeypatch.delenv("WORKER_MCP_ADMIN_WRITE_TOKEN_FILE", raising=False)
    monkeypatch.setenv("WORKER_MCP_ADMIN_DEADLINE_SECONDS", "30")
    monkeypatch.setattr(worker_admin, "_admin_blocked_until", 0.0)
    real_client = worker_admin.httpx2.AsyncClient

    def client_factory(**kwargs):
        fake.client_kwargs.append(kwargs)
        return real_client(**kwargs)

    monkeypatch.setattr(worker_admin, "streamable_http_client", fake.transport)
    monkeypatch.setattr(worker_admin, "Client", fake.client)
    monkeypatch.setattr(worker_admin.httpx2, "AsyncClient", client_factory)


@pytest.fixture
def admin_upstream(monkeypatch, tmp_path):
    fake = AdminUpstream()
    wire_admin(monkeypatch, tmp_path, fake)
    marker = worker_admin.actor.set(ACTOR)
    try:
        yield fake
    finally:
        worker_admin.actor.reset(marker)


def dispatched(tool, arguments=None, module=None):
    module = module or worker_admin

    async def call():
        return await module.dispatch(module.admin_call, tool, arguments or {})

    return asyncio.run(call())


def test_admin_tools_are_hidden_on_lan_and_scoped(apps):
    lan, public = apps[0], apps[1]
    lan_tools, _ = tools_list(lan)
    public_tools, _ = tools_list(public, tokens(public)["access_token"])
    names = [tool["name"] for tool in public_tools]
    for name in sorted(listeners.WORKER_TOOLS):
        assert name in names and name not in [tool["name"] for tool in lan_tools]
    for name in ("worker_status", "worker_providers_list", "worker_config_get",
                 "worker_usage_get", "worker_history"):
        tool = [tool for tool in public_tools if tool["name"] == name][0]
        assert tool["securitySchemes"] == [{"type": "oauth2", "scopes": ["mcp:read"]}]
    for name in ("worker_provider_update", "worker_config_update"):
        tool = [tool for tool in public_tools if tool["name"] == name][0]
        assert tool["securitySchemes"] == [{"type": "oauth2", "scopes": ["mcp:write"]}]
        assert tool["annotations"]["readOnlyHint"] is False


def test_lan_refuses_admin_tools_server_side(apps):
    result = rpc(apps[0], {"name": "worker_status", "arguments": {}})
    assert result["isError"] is True
    assert "authenticated OAuth listener" in result["content"][0]["text"]


def test_public_read_tool_requires_only_read_scope(apps):
    public = apps[1]
    token = tokens(public, scope="mcp:read")["access_token"]
    result = rpc(public, {"name": "worker_status", "arguments": {}}, token)
    assert result["isError"] is False


def test_public_write_tool_requires_write_scope(apps):
    public = apps[1]
    token = tokens(public, scope="mcp:read")["access_token"]
    result = rpc(public, {"name": "worker_provider_update",
                          "arguments": {"patch": {"WORKER_ROUTE_X_PRIORITY": "5"}}}, token)
    assert result["isError"] is True
    assert result["content"][0]["text"] == "mcp:write scope is required"


def test_actor_is_required(monkeypatch, tmp_path):
    fake = AdminUpstream()
    wire_admin(monkeypatch, tmp_path, fake)
    marker = worker_admin.actor.set(None)
    try:
        result = dispatched("worker_status")
    finally:
        worker_admin.actor.reset(marker)
    assert result["ok"] is False and result["error"]["code"] == "OAUTH"
    assert fake.attempts == []


def test_unconfigured_kind_disables_only_that_kind(admin_upstream, monkeypatch, tmp_path):
    wire_admin(monkeypatch, tmp_path, AdminUpstream(), write_token=False)
    assert dispatched("worker_status")["ok"] is True
    result = dispatched("worker_config_update", {"patch": {"WORKER_PROFILE_QUALITY": "high"}})
    assert result["error"]["code"] == "NOT_CONFIGURED"
    assert "WRITE_TOKEN_FILE" in result["error"]["detail"]


@pytest.mark.parametrize(("tool", "arguments"), [
    ("worker_config_update", {"patch": {}}),
    ("worker_config_update", {"patch": {"bad": "x"}}),
    ("worker_config_update", {"patch": {"WORKER_PROFILE_QUALITY": 5}}),
    ("worker_config_update", {"patch": {"WORKER_PROFILE_QUALITY": "x" * 4097}}),
    ("worker_config_update", {"patch": {"WORKER_PROFILE_QUALITY": "high"}, "operator_release": "x" * 513}),
    ("worker_history", {"limit": 0}),
    ("worker_history", {"limit": 101}),
    ("worker_usage_get", {"from": 5}),
    ("worker_status", {"order": []}),
])
def test_malformed_calls_are_refused_before_any_connection(admin_upstream, tool, arguments):
    result = dispatched(tool, arguments)
    assert result["ok"] is False
    assert result["error"]["worker_dispatch"] == "not_sent"
    assert admin_upstream.attempts == []


def test_read_call_uses_the_read_token(admin_upstream, monkeypatch, tmp_path):
    assert dispatched("worker_status")["ok"] is True
    assert admin_upstream.calls[0][0] == "worker_status"
    token = os.environ["WORKER_MCP_ADMIN_READ_TOKEN_FILE"]
    assert admin_upstream.client_kwargs[0]["headers"]["Authorization"] == "Bearer " + open(token).read().strip()
    assert "w" * 40 not in json.dumps(dispatched("worker_status"))


def test_write_call_uses_the_write_token_and_is_audited(admin_upstream, monkeypatch, tmp_path, caplog):
    with caplog.at_level("WARNING", logger="worker_admin"):
        result = dispatched("worker_config_update",
                            {"patch": {"WORKER_PROFILE_QUALITY": "high"}, "operator_release": "Freigabe X"})
    assert result["ok"] is True
    token = os.environ["WORKER_MCP_ADMIN_WRITE_TOKEN_FILE"]
    assert admin_upstream.client_kwargs[0]["headers"]["Authorization"] == "Bearer " + open(token).read().strip()
    audit = [record for record in caplog.records if "worker admin" in record.getMessage()]
    assert len(audit) == 1 and "config_update" in audit[0].getMessage() and ACTOR[:12] in audit[0].getMessage()


def test_read_calls_are_not_audited(admin_upstream, caplog):
    with caplog.at_level("WARNING", logger="worker_admin"):
        dispatched("worker_status")
    assert [record for record in caplog.records if "worker admin" in record.getMessage()] == []


def test_structured_worker_refusal_passes_through(admin_upstream):
    admin_upstream.is_error = True
    admin_upstream.text = {"code": "OPERATOR_RELEASE_REQUIRED",
                           "detail": "these changes need the explicit operator release",
                           "gated": ["WORKER_MONTH_LIMIT_USD: 5 -> 10"]}
    result = dispatched("worker_config_update", {"patch": {"WORKER_MONTH_LIMIT_USD": "10"}})
    assert result["ok"] is False
    assert result["error"]["code"] == "OPERATOR_RELEASE_REQUIRED"
    assert result["error"]["gated"] == ["WORKER_MONTH_LIMIT_USD: 5 -> 10"]


def test_unstructured_error_becomes_admin_error(admin_upstream):
    admin_upstream.is_error = True
    admin_upstream.text = {"error": "boom"}
    result = dispatched("worker_status")
    assert result["error"]["code"] == "ADMIN_ERROR"
    assert result["error"]["worker_dispatch"] == "sent"


def test_leaking_answer_is_rejected(admin_upstream, monkeypatch, tmp_path):
    write_file = str(secret(tmp_path, value="w" * 40))
    admin_upstream.text = {"status": "ok", "echo": "w" * 40}
    result = dispatched("worker_status")
    assert result["error"]["code"] == "REDACTED"
    assert result["error"]["worker_dispatch"] == "sent"
    assert write_file


def test_unreachable_route_cools_down(admin_upstream):
    admin_upstream.error = ConnectionRefusedError("refused")
    first = dispatched("worker_status")
    assert first["error"]["code"] == "UNAVAILABLE" and first["error"]["worker_dispatch"] == "not_sent"
    second = dispatched("worker_status")
    assert second["error"]["code"] == "UNAVAILABLE" and second["error"]["worker_dispatch"] == "not_sent"
    assert len(admin_upstream.attempts) == 1


def test_timeout_reports_possibly_sent(admin_upstream, monkeypatch, tmp_path):
    fake = AdminUpstream()

    async def slow(name, order):
        await asyncio.sleep(6.5)

    fake.call_tool = slow
    wire_admin(monkeypatch, tmp_path, fake)
    monkeypatch.setenv("WORKER_MCP_ADMIN_DEADLINE_SECONDS", "5")
    marker = worker_admin.actor.set(ACTOR)
    try:
        result = dispatched("worker_status")
    finally:
        worker_admin.actor.reset(marker)
    assert result["error"]["code"] == "TIMEOUT"
    assert result["error"]["worker_dispatch"] == "possibly_sent"
    assert worker_admin._admin_blocked_until == 0.0
