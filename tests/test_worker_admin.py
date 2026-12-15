"""Worker admin gateway: scoped tokens, structured refusals, audit and LAN isolation."""
import asyncio
import hashlib
import json
import os
from types import SimpleNamespace

import pytest

import listeners
import worker_admin
import worker_client
from test_oauth import (CLIENT, META, REDIRECT, apps, authorize, config, exchange, initialize, password_hash,
                        rpc_response, tokens, tools_list)
from test_worker_gateway import ACTOR, URL, secret, session, rpc, Upstream


READ_TOKEN = "r" * 40
WRITE_TOKEN = "w" * 40
PRECHECK_TOKEN = "p" * 40
# The verified OAuth identity the gateway derives from (sub, client_id).
OWNER = hashlib.sha256(json.dumps(["owner", CLIENT]).encode()).hexdigest()
OTHER_CLIENT = "https://chatgpt.com/oauth/other/client.json"
OTHER_REDIRECT = "https://chatgpt.com/connector/oauth/other"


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
            payload, errored = self.payload_for(name), False
        block = type("Block", (), {"type": "text", "text": json.dumps(payload) if isinstance(payload, dict) else payload})()
        return type("Result", (), {"content": [block], "is_error": errored})()

    @staticmethod
    def payload_for(name):
        if name == "worker_precheck":
            return {"status": "ok", "version": "test", "accepting": True,
                    "generated_at": "2026-12-15T00:00:00Z", "routes": [],
                    "limits": {"max_output_tokens": 2048, "max_timeout_ms": 60000,
                               "default_timeout_ms": 30000}}
        if name == "worker_providers_list":
            return {"status": "ok", "providers": []}
        if name == "worker_history":
            return {"status": "ok", "orders": []}
        return {"status": "ok", "routes": []}


def token_file(tmp_path, name, value):
    path = tmp_path / name
    path.write_text(value + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def grant_for(public, client_id, redirect_uri, **changes):
    code = authorize(public, client_id=client_id, redirect_uri=redirect_uri, **changes)
    response = exchange(public, code, client_id=client_id, redirect_uri=redirect_uri)
    assert response.status_code == 200, response.text
    return response.json()


def wire_admin(monkeypatch, tmp_path, fake, read_token=True, write_token=True, precheck_token=True,
               read_operators=True, write_operators=True, operator=ACTOR, allow_admin_write=True):
    monkeypatch.setenv("WORKER_MCP_URL", URL)
    for env_name, enabled, name, value in (
        ("WORKER_MCP_ADMIN_READ_TOKEN_FILE", read_token, "read-token.txt", READ_TOKEN),
        ("WORKER_MCP_ADMIN_WRITE_TOKEN_FILE", write_token, "write-token.txt", WRITE_TOKEN),
        ("WORKER_MCP_PRECHECK_TOKEN_FILE", precheck_token, "precheck-token.txt", PRECHECK_TOKEN),
    ):
        if enabled:
            monkeypatch.setenv(env_name, str(token_file(tmp_path, name, value)))
        else:
            monkeypatch.delenv(env_name, raising=False)
    for env_name, enabled, value in (
        ("WORKER_MCP_ADMIN_READ_OPERATORS", read_operators, operator),
        ("WORKER_MCP_ADMIN_WRITE_OPERATORS", write_operators, operator),
    ):
        if enabled:
            monkeypatch.setenv(env_name, value)
        else:
            monkeypatch.delenv(env_name, raising=False)
    if allow_admin_write:
        monkeypatch.setenv("WORKER_MCP_ALLOW_ADMIN_WRITE", "true")
    else:
        monkeypatch.delenv("WORKER_MCP_ALLOW_ADMIN_WRITE", raising=False)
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
    lan_names = [tool["name"] for tool in lan_tools]
    normal_tools, _ = tools_list(public, tokens(public, scope="mcp:read mcp:write offline_access")["access_token"])
    read_tools, _ = tools_list(public, tokens(public, scope="mcp:read mcp:admin:read offline_access")["access_token"])
    write_tools, _ = tools_list(public, tokens(public, scope="mcp:read mcp:admin:write offline_access")["access_token"])
    normal_names = [tool["name"] for tool in normal_tools]
    read_names = [tool["name"] for tool in read_tools]
    write_names = [tool["name"] for tool in write_tools]
    assert (len(normal_tools), len(read_tools), len(write_tools)) == (33, 37, 35)
    for name in sorted(listeners.WORKER_TOOLS):
        assert name not in lan_names
    # Normal master clients never see the administrative tools.
    assert {"worker_execute", "worker_status"} <= set(normal_names)
    assert not (set(normal_names) & listeners.ADMIN_TOOLS)
    # Admin read and admin write are separate discovery surfaces.
    for name in sorted(listeners.ADMIN_READ_TOOLS):
        assert name in read_names and name not in write_names and name not in normal_names
        tool = [tool for tool in read_tools if tool["name"] == name][0]
        assert tool["securitySchemes"] == [{"type": "oauth2", "scopes": ["mcp:admin:read"]}]
    for name in sorted(listeners.ADMIN_WRITE_TOOLS):
        assert name in write_names and name not in read_names and name not in normal_names
        tool = [tool for tool in write_tools if tool["name"] == name][0]
        assert tool["securitySchemes"] == [{"type": "oauth2", "scopes": ["mcp:admin:write"]}]
        assert tool["annotations"]["readOnlyHint"] is False
    for tool in normal_tools:
        if tool["name"] == "worker_execute":
            assert tool["securitySchemes"] == [{"type": "oauth2", "scopes": ["mcp:write"]}]
        if tool["name"] == "worker_status":
            assert tool["securitySchemes"] == [{"type": "oauth2", "scopes": ["mcp:read"]}]


def test_lan_refuses_admin_tools_server_side(apps):
    result = rpc(apps[0], {"name": "worker_status", "arguments": {}})
    assert result["isError"] is True
    assert "authenticated OAuth listener" in result["content"][0]["text"]


def test_public_read_tool_requires_only_read_scope(apps):
    public = apps[1]
    token = tokens(public, scope="mcp:read")["access_token"]
    result = rpc(public, {"name": "worker_status", "arguments": {}}, token)
    assert result["isError"] is False


def test_public_admin_write_tool_requires_admin_write_scope(apps):
    public = apps[1]
    token = tokens(public, scope="mcp:read")["access_token"]
    result = rpc(public, {"name": "worker_provider_update",
                          "arguments": {"patch": {"WORKER_ROUTE_X_PRIORITY": "5"}}}, token)
    assert result["isError"] is True
    assert result["content"][0]["text"] == "mcp:admin:write scope is required"
    assert 'scope="mcp:admin:write"' in result["_meta"]["mcp/www_authenticate"][0]


def test_normal_oauth_grant_cannot_reach_admin_tools(monkeypatch, tmp_path, apps):
    fake = AdminUpstream()
    wire_admin(monkeypatch, tmp_path, fake, operator=OWNER)
    public = apps[1]
    token = tokens(public, scope="mcp:read mcp:write offline_access")["access_token"]
    for tool, arguments, scope in (
        ("worker_providers_list", {}, "mcp:admin:read"),
        ("worker_config_update", {"patch": {"WORKER_PROFILE_QUALITY": "high"}}, "mcp:admin:write"),
    ):
        result = rpc(public, {"name": tool, "arguments": arguments}, token)
        assert result["isError"] is True
        assert result["content"][0]["text"] == scope + " scope is required"
        assert 'scope="' + scope + '"' in result["_meta"]["mcp/www_authenticate"][0]
    assert fake.attempts == []


def test_admin_scopes_separate_read_and_write_and_bound_same_pair_grants(monkeypatch, tmp_path, apps):
    fake = AdminUpstream()
    wire_admin(monkeypatch, tmp_path, fake, operator=OWNER, allow_admin_write=True)
    public = apps[1]
    # All three grants use the identical subject and client_id, so the owner
    # digest is the same; only their granted scopes differ.
    normal = tokens(public, scope="mcp:read mcp:write offline_access")["access_token"]
    read = tokens(public, scope="mcp:read mcp:admin:read offline_access")["access_token"]
    write = tokens(public, scope="mcp:read mcp:admin:write offline_access")["access_token"]
    denied = rpc(public, {"name": "worker_providers_list", "arguments": {}}, normal)
    assert denied["isError"] is True
    assert denied["content"][0]["text"] == "mcp:admin:read scope is required"
    assert fake.attempts == []
    read_ok = rpc(public, {"name": "worker_providers_list", "arguments": {}}, read)
    assert read_ok["isError"] is False and json.loads(read_ok["content"][0]["text"])["ok"] is True
    denied_write = rpc(public, {"name": "worker_config_update",
                                "arguments": {"patch": {"WORKER_PROFILE_QUALITY": "high"}}}, read)
    assert denied_write["isError"] is True
    assert denied_write["content"][0]["text"] == "mcp:admin:write scope is required"
    denied_read = rpc(public, {"name": "worker_providers_list", "arguments": {}}, write)
    assert denied_read["isError"] is True
    assert denied_read["content"][0]["text"] == "mcp:admin:read scope is required"
    write_ok = rpc(public, {"name": "worker_config_update",
                            "arguments": {"patch": {"WORKER_PROFILE_QUALITY": "high"}}}, write)
    assert write_ok["isError"] is False and json.loads(write_ok["content"][0]["text"])["ok"] is True
    assert [name for name, _ in fake.calls] == ["worker_providers_list", "worker_config_update"]


def test_admin_write_is_disabled_by_default_even_for_an_admin_write_grant(monkeypatch, tmp_path, apps):
    fake = AdminUpstream()
    wire_admin(monkeypatch, tmp_path, fake, operator=OWNER, allow_admin_write=False)
    public = apps[1]
    read = tokens(public, scope="mcp:read mcp:admin:read offline_access")["access_token"]
    write = tokens(public, scope="mcp:read mcp:admin:write offline_access")["access_token"]
    result = rpc(public, {"name": "worker_config_update",
                          "arguments": {"patch": {"WORKER_PROFILE_QUALITY": "high"}}}, write)
    payload = json.loads(result["content"][0]["text"])
    assert result["isError"] is False
    assert payload["ok"] is False
    assert payload["error"]["code"] == "NOT_CONFIGURED"
    assert payload["error"]["worker_dispatch"] == "not_sent"
    assert "WORKER_MCP_ALLOW_ADMIN_WRITE" in payload["error"]["detail"]
    assert fake.attempts == []
    read_result = rpc(public, {"name": "worker_providers_list", "arguments": {}}, read)
    assert json.loads(read_result["content"][0]["text"])["ok"] is True


def test_admin_write_flag_is_strict(admin_upstream, monkeypatch):
    monkeypatch.setenv("WORKER_MCP_ALLOW_ADMIN_WRITE", "maybe")
    result = dispatched("worker_config_update", {"patch": {"WORKER_PROFILE_QUALITY": "high"}})
    assert result["error"]["code"] == "CONFIG"
    assert result["error"]["worker_dispatch"] == "not_sent"
    assert admin_upstream.attempts == []


@pytest.mark.parametrize("allow_admin_write", [False, True])
def test_admin_allowlist_still_required_for_admin_scoped_grants(monkeypatch, tmp_path, apps, allow_admin_write):
    fake = AdminUpstream()
    wire_admin(monkeypatch, tmp_path, fake, operator="b" * 64, allow_admin_write=allow_admin_write)
    public = apps[1]
    read = tokens(public, scope="mcp:read mcp:admin:read offline_access")["access_token"]
    write = tokens(public, scope="mcp:read mcp:admin:write offline_access")["access_token"]
    read_result = rpc(public, {"name": "worker_providers_list", "arguments": {}}, read)
    assert json.loads(read_result["content"][0]["text"])["error"]["code"] == "FORBIDDEN"
    write_result = rpc(public, {"name": "worker_config_update",
                                "arguments": {"patch": {"WORKER_PROFILE_QUALITY": "high"}}}, write)
    assert json.loads(write_result["content"][0]["text"])["error"]["code"] == "FORBIDDEN"
    assert fake.attempts == []


def test_admin_authorization_uses_verified_identity_not_client_supplied_values(monkeypatch, tmp_path, apps):
    fake = AdminUpstream()
    wire_admin(monkeypatch, tmp_path, fake, operator=OWNER, allow_admin_write=True)
    public, oauth = apps[1], apps[2]
    oauth.store.cache_client(OTHER_CLIENT, dict(META, client_id=OTHER_CLIENT, redirect_uris=[OTHER_REDIRECT]))
    other_digest = hashlib.sha256(json.dumps(["owner", OTHER_CLIENT]).encode()).hexdigest()
    assert other_digest != OWNER
    token = grant_for(public, OTHER_CLIENT, OTHER_REDIRECT,
                      scope="mcp:read mcp:admin:read offline_access")["access_token"]
    spoofed = {"X-Client-Id": CLIENT, "X-OAuth-Client-Id": CLIENT, "MCP-Client-Id": CLIENT,
               "X-Forwarded-Client-Id": CLIENT}
    result = rpc(public, {"name": "worker_providers_list", "arguments": {}}, token, **spoofed)
    assert json.loads(result["content"][0]["text"])["error"]["code"] == "FORBIDDEN"
    # The worker_history `client` argument is only a filter, never an identity source.
    result = rpc(public, {"name": "worker_history", "arguments": {"client": "owner"}}, token)
    assert json.loads(result["content"][0]["text"])["error"]["code"] == "FORBIDDEN"
    assert fake.attempts == []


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
    assert dispatched("worker_precheck")["ok"] is True
    result = dispatched("worker_config_update", {"patch": {"WORKER_PROFILE_QUALITY": "high"}})
    assert result["error"]["code"] == "NOT_CONFIGURED"
    assert "WRITE_TOKEN_FILE" in result["error"]["detail"]
    wire_admin(monkeypatch, tmp_path, AdminUpstream(), read_token=False)
    result = dispatched("worker_providers_list")
    assert result["error"]["code"] == "NOT_CONFIGURED"
    assert "READ_TOKEN_FILE" in result["error"]["detail"]
    wire_admin(monkeypatch, tmp_path, AdminUpstream(), precheck_token=False)
    result = dispatched("worker_precheck")
    assert result["error"]["code"] == "NOT_CONFIGURED"
    assert "PRECHECK_TOKEN_FILE" in result["error"]["detail"]
    assert dispatched("worker_providers_list")["ok"] is True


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
    ("worker_precheck", {"order": []}),
])
def test_malformed_calls_are_refused_before_any_connection(admin_upstream, tool, arguments):
    result = dispatched(tool, arguments)
    assert result["ok"] is False
    assert result["error"]["worker_dispatch"] == "not_sent"
    assert admin_upstream.attempts == []


def test_read_call_uses_the_read_token(admin_upstream, monkeypatch, tmp_path):
    assert dispatched("worker_providers_list")["ok"] is True
    assert admin_upstream.calls[0][0] == "worker_providers_list"
    token = os.environ["WORKER_MCP_ADMIN_READ_TOKEN_FILE"]
    assert admin_upstream.client_kwargs[0]["headers"]["Authorization"] == "Bearer " + READ_TOKEN
    assert "w" * 40 not in json.dumps(dispatched("worker_providers_list"))


def test_precheck_call_uses_only_the_precheck_token(admin_upstream, monkeypatch, tmp_path):
    assert dispatched("worker_precheck", {"order": {"max_output_tokens": 128}})["ok"] is True
    assert admin_upstream.calls[0][0] == "worker_precheck"
    assert admin_upstream.client_kwargs[0]["headers"]["Authorization"] == "Bearer " + PRECHECK_TOKEN
    # The precheck route has no operator allowlist and must not need one, while
    # the admin read and write routes stay closed without it.
    wire_admin(monkeypatch, tmp_path, AdminUpstream(), read_operators=False, write_operators=False)
    assert dispatched("worker_precheck")["ok"] is True
    assert dispatched("worker_providers_list")["error"]["code"] == "NOT_CONFIGURED"
    assert dispatched("worker_config_update",
                      {"patch": {"WORKER_PROFILE_QUALITY": "high"}})["error"]["code"] == "NOT_CONFIGURED"


def test_precheck_forwards_cloud_fields_unmodified(admin_upstream):
    assert dispatched("worker_precheck", {"order": {"cloud_allowed": True}})["ok"] is True
    assert admin_upstream.calls[-1] == ("worker_precheck", {"order": {"cloud_allowed": True}})
    explicit = {"order": {"cloud_allowed": True, "data_class": "approved"}}
    assert dispatched("worker_precheck", explicit)["ok"] is True
    assert admin_upstream.calls[-1] == ("worker_precheck", explicit)


@pytest.mark.parametrize("tool, arguments, operators_env", [
    ("worker_providers_list", {}, "WORKER_MCP_ADMIN_READ_OPERATORS"),
    ("worker_config_update", {"patch": {"WORKER_PROFILE_QUALITY": "high"}},
     "WORKER_MCP_ADMIN_WRITE_OPERATORS"),
])
def test_admin_operator_allowlist_is_fail_closed(monkeypatch, tmp_path, tool, arguments, operators_env):
    fake = AdminUpstream()
    wire_admin(monkeypatch, tmp_path, fake)
    marker = worker_admin.actor.set(ACTOR)
    try:
        monkeypatch.delenv(operators_env)
        assert dispatched(tool, arguments)["error"]["code"] == "NOT_CONFIGURED"
        monkeypatch.setenv(operators_env, "")
        assert dispatched(tool, arguments)["error"]["code"] == "NOT_CONFIGURED"
        monkeypatch.setenv(operators_env, "not-a-digest")
        assert dispatched(tool, arguments)["error"]["code"] == "CONFIG"
        monkeypatch.setenv(operators_env, "b" * 64)
        assert dispatched(tool, arguments)["error"]["code"] == "FORBIDDEN"
        monkeypatch.setenv(operators_env, "B" * 64 + ", " + "a" * 64)
        assert dispatched(tool, arguments)["ok"] is True
    finally:
        worker_admin.actor.reset(marker)
    assert [name for name, _ in fake.calls] == [tool]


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


def test_structured_update_fields_and_history_null_pass_through(admin_upstream):
    admin_upstream.is_error = True
    admin_upstream.text = {"code": "RESTART_REQUIRED_FIELD",
                           "detail": "these fields need a server restart; the patch was not applied",
                           "fields": ["WORKER_MAX_TASK_BYTES"]}
    result = dispatched("worker_config_update", {"patch": {"WORKER_MAX_TASK_BYTES": "9000"}})
    assert result["error"]["code"] == "RESTART_REQUIRED_FIELD"
    assert result["error"]["fields"] == ["WORKER_MAX_TASK_BYTES"]
    admin_upstream.is_error = False
    admin_upstream.text = {"status": "ok", "orders": [{
        "request_id": "order-1", "status": "in_progress",
        "attempts": [{"attempt_no": 1, "state": "sent", "duration_ms": None}]}]}
    result = dispatched("worker_history", {"status": "in_progress"})
    assert result["ok"] is True
    assert result["worker"]["orders"][0]["attempts"][0]["duration_ms"] is None
    assert admin_upstream.calls[-1] == ("worker_history", {"status": "in_progress"})


def test_unstructured_error_becomes_admin_error(admin_upstream):
    admin_upstream.is_error = True
    admin_upstream.text = {"error": "boom"}
    result = dispatched("worker_status")
    assert result["error"]["code"] == "ADMIN_ERROR"
    assert result["error"]["worker_dispatch"] == "sent"


def test_leaking_answer_is_rejected(admin_upstream, monkeypatch, tmp_path):
    write_file = str(token_file(tmp_path, "leak-check.txt", "w" * 40))
    for tool, leaked in (("worker_precheck", PRECHECK_TOKEN),
                         ("worker_providers_list", READ_TOKEN),
                         ("worker_config_update", WRITE_TOKEN)):
        admin_upstream.text = {"status": "ok", "echo": leaked}
        arguments = {"patch": {"WORKER_PROFILE_QUALITY": "high"}} if tool == "worker_config_update" else {}
        result = dispatched(tool, arguments)
        assert result["error"]["code"] == "REDACTED"
        assert result["error"]["worker_dispatch"] == "sent"
    assert write_file


def test_unreachable_route_cools_down(admin_upstream):
    admin_upstream.error = ConnectionRefusedError("refused")
    first = dispatched("worker_status")
    assert first["ok"] is False and first["error"]["code"] == "UNAVAILABLE"
    assert first["error"]["worker_dispatch"] == "possibly_sent"
    assert first["error"]["retry_after_ms"] > 0
    second = dispatched("worker_status")
    assert second["error"]["code"] == "UNAVAILABLE" and second["error"]["worker_dispatch"] == "not_sent"
    assert len(admin_upstream.attempts) == 1


def test_generic_failure_after_call_start_is_possibly_sent(admin_upstream):
    admin_upstream.error = RuntimeError("boom")
    result = dispatched("worker_status")
    assert result["ok"] is False
    assert result["error"]["code"] == "UNAVAILABLE"
    assert result["error"]["worker_dispatch"] == "possibly_sent"
    assert result["error"]["cause"] == "RuntimeError"
    detail = result["error"]["detail"]
    assert "refused before it reached Worker MCP" not in detail
    assert "may have reached Worker MCP" in detail
    assert "do not resend it automatically" in detail
    assert len(admin_upstream.attempts) == 1
    assert [name for name, _ in admin_upstream.calls] == ["worker_status"]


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
    detail = result["error"]["detail"]
    assert "Worker MCP replied" not in detail
    assert "may have received the request" in detail
    assert "do not resend" in detail.lower()
    assert len(fake.attempts) == 1
    assert worker_admin._admin_blocked_until == 0.0


def test_admin_deadline_unwind_error_is_still_a_timeout(admin_upstream, monkeypatch):
    async def broken_on_cancel(name, order):
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            raise RuntimeError("transport broke while unwinding") from None

    admin_upstream.call_tool = broken_on_cancel
    real_from_env = worker_admin.from_env

    def fast_env(kind):
        cfg = real_from_env(kind)
        return worker_admin.AdminConfig(cfg.url, cfg.token, cfg.connect, cfg.cooldown, 0.5) if cfg else None

    monkeypatch.setattr(worker_admin, "from_env", fast_env)
    result = dispatched("worker_status")
    assert result["error"]["code"] == "TIMEOUT"
    assert result["error"]["worker_dispatch"] == "possibly_sent"
    assert "do not resend" in result["error"]["detail"].lower()
    assert len(admin_upstream.attempts) == 1
    assert worker_admin._admin_blocked_until == 0.0
