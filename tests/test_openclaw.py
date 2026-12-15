"""Unit, security, and ASGI integration tests for OpenClaw admin-http-rpc integration."""
import asyncio
import json

import httpx
import pytest

import openclaw_client as oc
import server
from test_oauth import apps, config, password_hash, tokens, tools_list, rpc_response

TOKEN = "test-only-openclaw-gateway-token-secret"
URL = "http://192.168.1.50:18789"
CHAT_ID = "123456789"


def run(awaitable):
    return asyncio.run(awaitable)


def make_config(**overrides):
    defaults = dict(
        rpc_url=URL + "/api/v1/admin/rpc",
        token=TOKEN,
        allow_write=True,
        allowed_telegram_chat_ids=frozenset({CHAT_ID}),
        allowed_agents=frozenset(),
        timeout_seconds=10.0,
    )
    defaults.update(overrides)
    return oc.OpenClawConfig(**defaults)


def client_with(handler, **cfg_overrides):
    return oc.OpenClawClient(make_config(**cfg_overrides), transport=httpx.MockTransport(handler))


def sample_job(**overrides):
    job = {
        "id": "job-1",
        "name": "Test Job",
        "enabled": False,
        "configRevision": "rev-1",
        "schedule": {"kind": "cron", "expr": "0 9 * * *", "tz": "Europe/Vienna"},
        "sessionTarget": "isolated",
        "wakeMode": "now",
        "payload": {"kind": "agentTurn", "message": "Check status", "toolsAllowIsDefault": True},
        "delivery": {"mode": "none"},
    }
    job.update(overrides)
    return job


def test_config_from_env_and_private_url_enforcement(monkeypatch, tmp_path):
    monkeypatch.delenv("OPENCLAW_URL", raising=False)
    monkeypatch.delenv("OPENCLAW_GATEWAY_TOKEN", raising=False)
    monkeypatch.delenv("OPENCLAW_GATEWAY_TOKEN_FILE", raising=False)
    with pytest.raises(oc.OpenClawError) as exc:
        oc.OpenClawConfig.from_env()
    assert exc.value.code == "OPENCLAW_NOT_CONFIGURED"

    token_file = tmp_path / "gw.token"
    token_file.write_text(TOKEN + "\n", encoding="utf-8")
    monkeypatch.setenv("OPENCLAW_URL", URL)
    monkeypatch.setenv("OPENCLAW_GATEWAY_TOKEN_FILE", str(token_file))
    monkeypatch.delenv("OPENCLAW_ALLOW_WRITE", raising=False)
    cfg = oc.OpenClawConfig.from_env()
    assert cfg.rpc_url == URL + "/api/v1/admin/rpc"
    assert cfg.allow_write is False
    assert TOKEN not in repr(cfg)

    for bad_url in ("https://example.org", "http://8.8.8.8:18789", "http://user:pass@10.0.0.1:18789",
                    "http://192.168.1.50:18789/other", "ftp://192.168.1.50:18789"):
        monkeypatch.setenv("OPENCLAW_URL", bad_url)
        with pytest.raises(oc.OpenClawError) as err:
            oc.OpenClawConfig.from_env()
        assert err.value.code == "OPENCLAW_CONFIG_ERROR"

    # Internal Docker service host and loopback are accepted.
    for good_url in ("http://openclaw-gateway:18789", "http://127.0.0.1:18789/api/v1/admin/rpc"):
        monkeypatch.setenv("OPENCLAW_URL", good_url)
        assert oc.OpenClawConfig.from_env().rpc_url.endswith("/api/v1/admin/rpc")


@pytest.mark.parametrize("method", [
    "config.get", "config.set", "config.patch", "exec.approvals.set",
    "device.pair.approve", "node.list", "agents.delete", "cron.*", "sessions.send", "agent",
])
def test_rpc_hard_allowlist_blocks_disallowed_methods(method):
    calls = []
    client = client_with(lambda req: calls.append(req) or httpx.Response(200, json={"ok": True, "payload": {}}))
    with pytest.raises(oc.OpenClawError) as exc:
        run(client.rpc(method, {}))
    assert exc.value.code == "OPENCLAW_METHOD_DENIED"
    assert calls == []


def test_write_kill_switch_defaults_false_and_blocks_all_writes():
    calls = []
    client = client_with(lambda req: calls.append(req) or httpx.Response(200, json={"ok": True, "payload": {}}),
                         allow_write=False)
    for coro in (
        client.cron_add(name="x", schedule={"kind": "cron", "expr": "0 9 * * *"}, payload={"kind": "agentTurn", "message": "hi"}),
        client.cron_update(job_id="job-1", patch={"enabled": False}),
        client.cron_remove("job-1"),
        client.cron_run(job_id="job-1"),
    ):
        with pytest.raises(oc.OpenClawError) as exc:
            run(coro)
        assert exc.value.code == "OPENCLAW_WRITE_DISABLED"
    assert calls == []


def test_http_errors_correlation_redaction_and_no_write_retries():
    calls = []
    def handler(request):
        calls.append(request)
        body = json.loads(request.content)
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        if body["method"] == "health":
            return httpx.Response(200, json={"id": "wrong-id", "ok": True, "payload": {}})
        if body["method"] == "status":
            return httpx.Response(401, json={"ok": False, "error": {"message": f"bad {TOKEN}"}})
        if body["method"] == "cron.status":
            return httpx.Response(404, text="Not Found")
        if body["method"] == "cron.list":
            return httpx.Response(503, json={"id": body["id"], "ok": False,
                                             "error": {"code": "UNAVAILABLE", "message": f"busy {TOKEN}", "retryAfterMs": 2500}})
        if body["method"] == "cron.add":
            raise httpx.ReadTimeout(f"timeout {TOKEN}")
        return httpx.Response(200, json={"id": body["id"], "ok": True, "payload": {"echo": TOKEN}})

    client = client_with(handler)
    with pytest.raises(oc.OpenClawError) as exc:
        run(client.rpc("health", {}))
    assert exc.value.code == "OPENCLAW_CORRELATION_ERROR"

    with pytest.raises(oc.OpenClawError) as exc:
        run(client.rpc("status", {}))
    assert exc.value.code == "OPENCLAW_AUTH_ERROR" and TOKEN not in exc.value.message

    with pytest.raises(oc.OpenClawError) as exc:
        run(client.rpc("cron.status", {}))
    assert exc.value.code == "OPENCLAW_PLUGIN_DISABLED"

    with pytest.raises(oc.OpenClawError) as exc:
        run(client.rpc("cron.list", {}))
    assert exc.value.code == "OPENCLAW_UNAVAILABLE" and exc.value.retry_after_ms == 2500
    assert TOKEN not in exc.value.message

    # Write timeout must NOT be retried automatically.
    before = len(calls)
    with pytest.raises(oc.OpenClawError) as exc:
        run(client.cron_add(name="NoRetry", schedule={"kind": "cron", "expr": "0 9 * * *"},
                            payload={"kind": "agentTurn", "message": "hi"}))
    assert exc.value.code == "OPENCLAW_TIMEOUT" and len(calls) == before + 1
    assert TOKEN not in exc.value.message

    # Redaction on success payload.
    assert TOKEN not in json.dumps(run(client.rpc("agents.list", {})))


@pytest.mark.parametrize("schedule", [
    {"kind": "on-exit", "command": "ls"},
    {"kind": "stream", "command": ["tail", "-f", "/var/log/syslog"]},
    {"kind": "cron", "expr": "0 9 * * *", "tz": "Bad Timezone!"},
    {"kind": "cron", "expr": "bad"},
    {"kind": "every", "everyMs": 0},
])
def test_schedule_policy_validation(schedule):
    client = client_with(lambda req: httpx.Response(200, json={"ok": True, "payload": {}}))
    with pytest.raises(oc.OpenClawError) as exc:
        run(client.cron_add(name="BadSched", schedule=schedule, payload={"kind": "agentTurn", "message": "hi"}))
    assert exc.value.code in ("OPENCLAW_POLICY_DENIED", "OPENCLAW_INVALID_ARGUMENT")


@pytest.mark.parametrize("payload", [
    {"kind": "command", "argv": ["sh", "-c", "id"]},
    {"kind": "script", "script": "console.log(1)"},
    {"kind": "agentTurn", "message": "hi", "allowUnsafeExternalContent": True},
    {"kind": "agentTurn", "message": "hi", "toolsAllow": []},
    {"kind": "agentTurn", "message": "hi", "toolsAllow": ["*"]},
    {"kind": "agentTurn", "message": "hi", "toolsAllow": ["unapproved"]},
    {"kind": "agentTurn", "message": "hi", "toolsAllow": ["exec"]},
    {"kind": "agentTurn", "message": "hi", "toolsAllow": ["gateway"]},
])
def test_payload_policy_blocks_shell_script_and_dangerous_tools(payload):
    client = client_with(lambda req: httpx.Response(200, json={"ok": True, "payload": {}}))
    with pytest.raises(oc.OpenClawError) as exc:
        run(client.cron_add(name="BadPayload", schedule={"kind": "cron", "expr": "0 9 * * *"}, payload=payload))
    assert exc.value.code == "OPENCLAW_POLICY_DENIED"


def test_delivery_allowlist_and_default_none():
    sent = []
    def handler(request):
        body = json.loads(request.content)
        sent.append(body)
        return httpx.Response(200, json={"id": body["id"], "ok": True, "payload": sample_job()})

    # Empty telegram allowlist: omitted delivery defaults to mode="none" and succeeds.
    no_tg_client = client_with(handler, allowed_telegram_chat_ids=frozenset())
    run(no_tg_client.cron_add(name="SilentJob", schedule={"kind": "cron", "expr": "0 9 * * *", "tz": "Europe/Vienna"},
                              payload={"kind": "agentTurn", "message": "check"}))
    assert sent[-1]["params"]["delivery"] == {"mode": "none"}
    assert sent[-1]["params"]["payload"]["toolsAllow"] == ["session_status"]
    assert sent[-1]["params"]["declarationKey"].startswith("ck-mcp:")

    # Empty telegram allowlist refuses ANY external announce delivery.
    with pytest.raises(oc.OpenClawError) as exc:
        run(no_tg_client.cron_add(name="LoudJob", schedule={"kind": "cron", "expr": "0 9 * * *"},
                                  payload={"kind": "agentTurn", "message": "check"},
                                  delivery={"mode": "announce", "channel": "telegram", "to": CHAT_ID}))
    assert exc.value.code == "OPENCLAW_DELIVERY_DENIED"

    # Configured allowlist rejects webhook, 'last', other channels, and wrong chat IDs.
    tg_client = client_with(handler, allowed_telegram_chat_ids=frozenset({CHAT_ID}))
    for bad_delivery in (
        {"mode": "webhook", "to": "https://evil.example/hook"},
        {"mode": "announce", "channel": "last"},
        {"mode": "announce", "channel": "slack", "to": CHAT_ID},
        {"mode": "announce", "channel": "telegram", "to": "999999999"},
    ):
        with pytest.raises(oc.OpenClawError) as exc:
            run(tg_client.cron_add(name="BadDeliv", schedule={"kind": "cron", "expr": "0 9 * * *"},
                                   payload={"kind": "agentTurn", "message": "check"}, delivery=bad_delivery))
        assert exc.value.code == "OPENCLAW_DELIVERY_DENIED"

    # Authorized telegram chat ID succeeds.
    run(tg_client.cron_add(name="OkDeliv", schedule={"kind": "cron", "expr": "0 9 * * *", "tz": "Europe/Vienna"},
                           payload={"kind": "agentTurn", "message": "check"},
                           delivery={"mode": "announce", "channel": "telegram", "to": CHAT_ID}))
    assert sent[-1]["params"]["delivery"] == {"mode": "announce", "channel": "telegram", "to": CHAT_ID}


def test_deterministic_declaration_key_prevents_duplicates():
    keys = []
    def handler(request):
        body = json.loads(request.content)
        keys.append(body["params"]["declarationKey"])
        return httpx.Response(200, json={"id": body["id"], "ok": True, "payload": {"created": len(keys) == 1, "job": sample_job()}})

    client = client_with(handler)
    kwargs = dict(name="Netflix-Kursalarm", schedule={"kind": "cron", "expr": "0 18 * * *", "tz": "Europe/Vienna"},
                  payload={"kind": "agentTurn", "message": "Pruefe NFLX"})
    run(client.cron_add(**kwargs))
    run(client.cron_add(**kwargs))
    assert keys[0] == keys[1] and keys[0].startswith("ck-mcp:")


def test_cron_update_validates_merged_job_and_passes_config_revision():
    sent = []
    def handler(request):
        body = json.loads(request.content)
        sent.append(body)
        if body["method"] == "cron.get":
            job = sample_job(enabled=True,configRevision="rev-2") if len(sent)>1 and sent[-2]["method"]=="cron.update" else sample_job()
            return httpx.Response(200, json={"id": body["id"], "ok": True, "payload": job})
        return httpx.Response(200, json={"id": body["id"], "ok": True, "payload": sample_job(enabled=True)})

    client = client_with(handler, allowed_agents=frozenset({"main"}))
    # Missing agent and unresolvable default remain denied.
    with pytest.raises(oc.OpenClawError) as exc:
        run(client.cron_update(job_id="job-1", patch={"enabled": True}))
    assert exc.value.code == "OPENCLAW_AGENT_DENIED"
    assert [m["method"] for m in sent] == ["cron.get", "agents.list"]

    # Rejects patch attempting to inject command payload or trigger script.
    client2 = client_with(handler)
    for bad_patch in (
        {"payload": {"kind": "command", "argv": ["sh"]}},
        {"trigger": {"script": "exit 0"}},
        {"delivery": {"mode": "announce", "channel": "telegram", "to": "unauthorized"}},
    ):
        with pytest.raises(oc.OpenClawError) as exc:
            run(client2.cron_update(job_id="job-1", patch=bad_patch))
        assert exc.value.code in ("OPENCLAW_POLICY_DENIED", "OPENCLAW_DELIVERY_DENIED")

    # Valid patch passes expectedConfigRevision automatically from cron.get.
    sent.clear()
    run(client2.cron_update(job_id="job-1", patch={"enabled": True}))
    assert [m["method"] for m in sent] == ["cron.get", "cron.update", "cron.get"]
    assert sent[1]["params"]["expectedConfigRevision"] == "rev-1"


def test_cron_run_validates_existing_job_before_executing():
    sent = []
    unsafe_job = sample_job(payload={"kind": "command", "argv": ["sh", "-c", "whoami"]})
    def handler(request):
        body = json.loads(request.content)
        sent.append(body)
        if body["method"] == "cron.get":
            return httpx.Response(200, json={"id": body["id"], "ok": True, "payload": unsafe_job})
        return httpx.Response(200, json={"id": body["id"], "ok": True, "payload": {"enqueued": True, "runId": "r1"}})

    client = client_with(handler)
    with pytest.raises(oc.OpenClawError) as exc:
        run(client.cron_run(job_id="job-1"))
    assert exc.value.code == "OPENCLAW_POLICY_DENIED"
    assert [m["method"] for m in sent] == ["cron.get"]

    # Safe job runs cleanly.
    unsafe_job = sample_job()
    sent.clear()
    res = run(client.cron_run(job_id="job-1", mode="force", wait_timeout_ms=5000))
    assert res["ok"] is True and [m["method"] for m in sent] == ["cron.get", "cron.run"]
    assert sent[1]["params"] == {"id": "job-1", "mode": "force", "waitTimeoutMs": 5000}


def test_cron_remove_requires_valid_job_id():
    client = client_with(lambda req: httpx.Response(200, json={"ok": True, "payload": {}}))
    for bad_id in ("", "   ", "../etc/passwd", "a/b"):
        with pytest.raises(oc.OpenClawError) as exc:
            run(client.cron_remove(bad_id))
        assert exc.value.code == "OPENCLAW_INVALID_ARGUMENT"


def test_external_oauth_enforces_mcp_write_for_openclaw_writes_and_keeps_other_tools_working(apps, monkeypatch):
    lan, public, _ = apps
    monkeypatch.delenv("OPENCLAW_URL", raising=False)
    monkeypatch.delenv("OPENCLAW_GATEWAY_TOKEN", raising=False)

    # Read-only OAuth token (mcp:read only): read tools work, write tools are denied with mcp:write challenge.
    read_token = tokens(public, scope="mcp:read")["access_token"]
    _, read_headers = tools_list(public, read_token)
    res_time = rpc_response(public.post("/mcp", headers=read_headers, json={
        "jsonrpc": "2.0", "id": 10, "method": "tools/call",
        "params": {"name": "current_time", "arguments": {}}}))
    assert not res_time["result"].get("isError")

    res_status = rpc_response(public.post("/mcp", headers=read_headers, json={
        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": {"name": "openclaw_status", "arguments": {}}}))
    assert json.loads(res_status["result"]["content"][0]["text"])["error"]["code"] == "OPENCLAW_NOT_CONFIGURED"

    res_write_denied = rpc_response(public.post("/mcp", headers=read_headers, json={
        "jsonrpc": "2.0", "id": 12, "method": "tools/call",
        "params": {"name": "openclaw_cron_remove", "arguments": {"job_id": "job-1"}}}))
    assert res_write_denied["result"]["isError"] is True
    www = res_write_denied["result"]["_meta"]["mcp/www_authenticate"][0]
    assert 'scope="mcp:write"' in www and 'error="insufficient_scope"' in www

    # Legacy static bearer token is also denied on write tools.
    _, legacy_headers = tools_list(public, "test-only-legacy-token")
    res_legacy_denied = rpc_response(public.post("/mcp", headers=legacy_headers, json={
        "jsonrpc": "2.0", "id": 13, "method": "tools/call",
        "params": {"name": "openclaw_cron_remove", "arguments": {"job_id": "job-1"}}}))
    assert res_legacy_denied["result"]["isError"] is True

    # OAuth token with mcp:read + mcp:write passes the OAuth scope check and reaches the tool handler.
    rw_token = tokens(public, scope="mcp:read mcp:write")["access_token"]
    _, rw_headers = tools_list(public, rw_token)
    res_rw = rpc_response(public.post("/mcp", headers=rw_headers, json={
        "jsonrpc": "2.0", "id": 14, "method": "tools/call",
        "params": {"name": "openclaw_cron_remove", "arguments": {"job_id": "job-1"}}}))
    assert not res_rw["result"].get("isError")
    assert json.loads(res_rw["result"]["content"][0]["text"])["error"]["code"] == "OPENCLAW_NOT_CONFIGURED"
