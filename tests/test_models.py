import json
from copy import deepcopy
from unittest.mock import AsyncMock

import pytest

import openclaw_models as m
from openclaw_client import OpenClawClient, OpenClawError
from test_openclaw import make_config, run, sample_job
from test_oauth import apps, config, password_hash, tools_list, rpc_response  # noqa: F401

A, B, C = "demo/a", "demo/b", "demo/c"
BASE = {
    "agents": {"defaults": {"model": {"primary": A, "fallbacks": [B]}, "models": {A: {}}}, "entries": {"main": {}}},
    "private": "never-return",
}
RULE = {"runtime": "test", "tested": True, "costApproved": True}


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(m,"actor",__import__("contextvars").ContextVar("actor",default="owner"))
    rules = {"approved": {k: RULE for k in (A, B, C)}}
    monkeypatch.setattr(m, "policy", lambda: rules)
    monkeypatch.setattr(m, "BACKUPS", tmp_path)
    cfg = deepcopy(BASE)
    rows = [
        {
            "provider": "demo",
            "id": k[-1],
            "available": True,
            "thinkingLevels": [{"id": "low"}],
            "agentRuntime": {"id": "test"},
            "apiKey": "never-return",
        }
        for k in (A, B, C)
    ]
    data = {
        "config.get": {
            "sourceConfig": cfg,
            "valid": True,
            "hash": "r",
            "configRevisionHash": "v",
            "appliedConfigHash": "v",
        },
        "config.schema.lookup": {"reloadKind": "hot"},
        "models.list": {"models": rows},
        "models.authStatus": {
            "providers": [
                {
                    "provider": "demo",
                    "status": "ok",
                    "profiles": [{"email": "never-return", "type": "oauth", "status": "ok"}],
                }
            ]
        },
        "agents.list": {"defaultId": "main", "agents": [{"id": "main", "model": cfg["agents"]["defaults"]["model"]}]},
        "cron.list": {"jobs": []},
        "cron.get": sample_job(),
        "cron.runs": {"entries": []},
        "health": {"ok": True},
    }
    client = OpenClawClient(make_config())
    writes = []

    async def call(method, params=None, **kwargs):
        if method == "config.patch":
            writes.append(params)
            snap = data["config.get"]
            assert params["baseHash"] == snap["hash"]
            snap.update(sourceConfig=m.merge(snap["sourceConfig"], json.loads(params["raw"])), hash="new")
            return {"hash": "new"}
        if method == "cron.update":
            data["cron.get"]=m.merge(data["cron.get"],params["patch"])
            data["cron.get"]["configRevision"]="rev-2"
            return params["patch"]
        return deepcopy(data[method])

    client._model_rpc = AsyncMock(side_effect=call)
    client.rpc = AsyncMock(side_effect=call)
    return client, data, rules, writes


@pytest.mark.parametrize("view", ["config", "catalog", "job"])
def test_filtered_inventory(env, view):
    client, *_ = env
    result = run(m.inventory(client, view, None, None, None, 0, 10, False, "job-1"))
    assert "never-return" not in json.dumps(result) and "content" not in result
    if view == "config":
        assert result["providers"]["demo"]["status"] == "ok"
    if view == "catalog":
        assert result["total"] == 3
    if view == "job":
        assert result["expected"] == A and result["inherited"]


@pytest.mark.parametrize("model", ["claude-sonnet-5-5", "claude-opus-5-5"])
def test_native_claude_catalog_and_exact_approval_for_all_four_tools(env, model):
    client, data, policy, writes = env
    ref = "anthropic/" + model
    cfg = data["config.get"]["sourceConfig"]
    cfg["agents"]["defaults"]["models"][ref] = {"agentRuntime": {"id": "claude-cli"}}
    cfg["plugins"] = {"entries": {"llm-task": {"enabled": True, "llm": {"allowModelOverride": True}}}}
    data["models.list"]["models"].append({
        "provider": "anthropic", "id": model, "available": True,
        "thinkingLevels": [{"id": "low"}], "agentRuntime": {"id": "claude-cli"},
    })
    data["models.authStatus"]["providers"].append({"provider": "anthropic", "status": "ok", "profiles": []})
    catalog = run(m.inventory(client, "catalog", "anthropic", ref, None, 0, 10, False, None))
    assert catalog["models"][0]["runtime"] == "claude-cli"

    def qualify():
        return run(m.qualify(client, ref, "low", False, False, None))

    def update():
        return run(m.update(client, "r", {"primary": ref, "thinking": "low"}, "defaults", True, None))

    def cron_update():
        return run(client.cron_update(job_id="job-1", expected_config_revision="rev-1", dry_run=True,
                                      patch={"payload": {"kind": "agentTurn", "model": ref, "thinking": "low"}}))

    for operation in (qualify, update, cron_update):
        with pytest.raises(OpenClawError, match="MODEL_APPROVAL"):
            operation()
    policy["approved"][ref] = {"runtime": "claude-cli", "tested": True, "costApproved": True}
    assert qualify()["runtime"] == "claude-cli" and qualify()["inferenceTested"] is False
    assert update()["wouldChange"] and cron_update()["valid"]
    assert cfg["agents"]["defaults"]["model"] == BASE["agents"]["defaults"]["model"]
    assert not writes
    policy["approved"][ref]["runtime"] = "openclaw"
    for operation in (qualify, update, cron_update):
        with pytest.raises(OpenClawError, match="MODEL_APPROVAL"):
            operation()


@pytest.mark.parametrize(
    "target,change",
    [
        ("defaults", {"primary": C}),
        ("defaults", {"fallbacks": [C, B]}),
        ("agent:main", {"thinking": "low"}),
        ("agent:main", {"primary": C}),
        ("alias:demo/a", {"alias": "demo-a"}),
        ("allowlist", {"allow": [A, B]}),
    ],
)
def test_preview_apply_and_recovery(env, tmp_path, target, change):
    client, data, rules, writes = env
    preview = run(m.update(client, "r", change, target, True, None))
    assert preview["wouldChange"] and not writes and "never-return" not in json.dumps(preview)
    plan = preview["planId"]
    with pytest.raises(OpenClawError):
        run(m.update(client, "r", change, target, False, "invalid"))
    assert run(m.update(client, "r", change, target, False, plan))["healthy"]
    assert len(writes) == 1
    backup = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert "never-return" not in json.dumps(backup)
    assert m.merge(data["config.get"]["sourceConfig"], backup["inverse"]) == BASE
    with pytest.raises(OpenClawError, match="CONFLICT"):
        run(m.update(client, "r", change, target, False, "invalid"))


@pytest.mark.parametrize(
    "change",
    [
        {"primary": "other/unknown"},
        {"thinking": "ultra"},
        {"fallbacks": [A]},
        {"fallbacks": [B, B]},
        {"fallbacks": []},
        {"primary": None},
        {"baseUrl": "https://invalid.example"},
        {"agentRuntime": "custom"},
        {"modelPolicy": {}},
        {"primary": "demo/missing"},
    ],
)
def test_reject(env, change):
    with pytest.raises(OpenClawError):
        run(m.update(env[0], "r", change, "defaults", True, None))
    assert not env[-1]


@pytest.mark.parametrize("failure", ["expired", "offline", "runtime", "health", "restart", "timeout"])
def test_fail_closed(env, failure):
    client, data, rules, writes = env
    change = {"primary": C}
    plan = run(m.update(client, "r", change, "defaults", True, None))["planId"]
    if failure == "expired":
        data["models.authStatus"]["providers"][0]["status"] = "expired"
    if failure == "offline":
        data["models.list"]["models"][-1]["available"] = False
    if failure == "runtime":
        data["models.list"]["models"][-1]["agentRuntime"]["id"] = "other"
    if failure == "health":
        data["health"]["ok"] = False
    if failure == "restart":
        data["config.schema.lookup"]["reloadKind"] = "restart"
    if failure == "timeout":
        original = client._model_rpc.side_effect

        async def timeout(method, params=None):
            if method == "config.patch":
                writes.append(params)
                raise TimeoutError
            return await original(method, params)

        client._model_rpc.side_effect = timeout
    with pytest.raises(OpenClawError):
        run(m.update(client, "r", change, "defaults", False, plan))
    assert len(writes) == int(failure in ("health", "timeout"))


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "localhost",
        "example.com",
        "8.8.8.8",
        "10.0.0.1/path",
        "10.0.0.1@evil",
        "10.0.0.9",
    ],
)
def test_endpoint(ip):
    rule = dict(
        egressLocked=True,
        redirectsBlocked=True,
        api="openai-completions",
        ip="10.0.0.8",
        managementHosts=["10.0.0.9"],
        port=8080,
        timeoutSeconds=30,
        models=[dict(id="demo", contextWindow=8192, maxTokens=512)],
    )
    assert m.local_provider("local-demo", rule)["baseUrl"] == "https://10.0.0.8:8080/v1"
    with pytest.raises((OpenClawError, ValueError)):
        m.local_provider("local-demo", dict(rule, ip=ip))


@pytest.mark.parametrize("model", [C, None])
def test_job_override(env, model):
    client, data, *_ = env
    data["cron.get"]["payload"]["model"] = C
    patch = {"payload": {"kind": "agentTurn", "model": model}}
    run(client.cron_update(job_id="job-1", patch=patch, expected_config_revision="rev-1"))
    assert client.rpc.await_args_list[-2].args[1]["patch"] == patch
    with pytest.raises(OpenClawError):
        run(client.cron_update(job_id="job-1", patch=patch, expected_config_revision="stale"))


def test_job_override_to_inherited_fallback(env):
    client, data, *_ = env
    # The global fallback B is a valid eligible route. Selecting it as the job's
    # primary must not leave a duplicate fallback and then fail MODEL_FALLBACK.
    patch = {"payload": {"kind": "agentTurn", "model": B}}
    result = run(
        client.cron_update(job_id="job-1", patch=patch, expected_config_revision="rev-1")
    )
    assert result["ok"] is True
    assert result["result"]["payload"]["model"] == B
    assert client.rpc.await_args_list[-2].args[1]["patch"] == patch


def test_job_override_with_explicit_empty_fallbacks(env):
    client, data, *_ = env
    patch = {"payload": {"kind": "agentTurn", "model": B, "fallbacks": []}}
    result = run(
        client.cron_update(job_id="job-1", patch=patch, expected_config_revision="rev-1")
    )
    assert result["ok"] is True
    assert result["result"]["payload"]["model"] == B
    assert result["result"]["payload"]["fallbacks"] == []


def test_thinking_only_update_cannot_clear_inherited_fallbacks(env):
    client, data, *_ = env
    data["cron.get"]["payload"].pop("model", None)
    patch = {"payload": {"kind": "agentTurn", "fallbacks": []}}
    with pytest.raises(OpenClawError, match="MODEL_FALLBACK"):
        run(
            client.cron_update(
                job_id="job-1", patch=patch, expected_config_revision="rev-1"
            )
        )


def test_job_override_to_inherited_fallback_with_existing_route_policy(env, monkeypatch):
    client, data, _, _ = env
    preset = "openrouter/@preset/openclaw-cloud"
    cfg = data["config.get"]["sourceConfig"]
    cfg["agents"]["defaults"]["model"] = {"primary": A, "fallbacks": [preset]}
    cfg["agents"]["defaults"]["models"] = {A: {}, preset: {}}
    data["agents.list"]["agents"][0]["model"] = {"primary": A, "fallbacks": [preset]}
    data["models.list"]["models"].append(
        {
            "provider": "openrouter",
            "id": "@preset/openclaw-cloud",
            "available": True,
            "supportsTools": True,
            "thinkingLevels": [{"id": "low"}, {"id": "high"}],
        }
    )
    data["models.authStatus"]["providers"].append(
        {"provider": "openrouter", "status": "static", "profiles": []}
    )
    monkeypatch.setattr(m, "policy", lambda: {})
    data["cron.get"]["payload"] = {
        "kind": "agentTurn",
        "message": "Check status",
        "model": preset,
        "thinking": "low",
        "toolsAllowIsDefault": True,
    }
    patch = {"payload": {"kind": "agentTurn", "model": preset}}
    result = run(
        client.cron_update(job_id="job-1", patch=patch, expected_config_revision="rev-1")
    )
    assert result["ok"] is True
    assert result["result"]["payload"]["model"] == preset


def test_job_override_keeps_missing_inherited_fallback_rejected(env):
    client, data, *_ = env
    data["cron.get"]["payload"].pop("model", None)
    data["agents.list"]["agents"][0]["model"] = {"primary": A, "fallbacks": []}
    data["cron.get"]["payload"]["model"] = None
    patch = {"payload": {"kind": "agentTurn", "thinking": "low"}}
    with pytest.raises(OpenClawError, match="MODEL_FALLBACK"):
        run(
            client.cron_update(
                job_id="job-1", patch=patch, expected_config_revision="rev-1"
            )
        )


def test_scope_and_kill_switch(apps):  # noqa: F811
    _, public, _ = apps
    _, headers = tools_list(public, "test-only-legacy-token")
    result = rpc_response(
        public.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "openclaw_models_update", "arguments": {"changes": {}, "expected_revision": "r"}},
            },
        )
    )
    assert "mcp:write" in str(result["result"]["_meta"])
    with pytest.raises(OpenClawError, match="WRITE_DISABLED"):
        run(m.update(OpenClawClient(make_config(allow_write=False)), "r", {}, "defaults", False, None))


def test_registered_topic_only(env, tmp_path):
    from test_openclaw_telegram_topics import _make_config

    client = env[0]
    client.config = _make_config(tmp_path)
    before = deepcopy(client.config.telegram_topics)
    result = run(m.update(client, "r", {"primary": C}, "topic:portfolio", True, None))
    assert result["after"]["topics"]["portfolio"] == C
    assert client.config.telegram_topics == before
    assert before.by_id["portfolio"].chat_id not in json.dumps(result)
    with pytest.raises(OpenClawError):
        run(m.update(client, "r", {"primary": A}, "topic:disabled-topic", True, None))


def test_implicit_job_agent(env):
    client = env[0]
    client.config = make_config(allowed_agents=frozenset({"main"}))
    patch = {"payload": {"kind": "agentTurn", "model": C}}
    run(client.cron_update(job_id="job-1", patch=patch, expected_config_revision="rev-1"))
    assert client.rpc.await_args_list[-2].args[1]["patch"] == patch


def test_usage(env):
    client, data, *_ = env
    data.update(
        {
            "usage.cost": {"totals": {"totalCost": 2, "input": 10}},
            "usage.status": {
                "providers": [{"provider": "demo", "accountEmail": "never-return", "windows": [{"usedPercent": 2}]}]
            },
        }
    )
    result = run(m.inventory(client, "usage", None, None, None, 0, 10, False, None))
    assert result["billed"] is None and "never-return" not in json.dumps(result)


def test_lan_write_denied(apps):  # noqa: F811
    lan = apps[0]
    _, headers = tools_list(lan)
    result = rpc_response(
        lan.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "openclaw_models_update", "arguments": {"changes": {}, "expected_revision": "r"}},
            },
        )
    )
    assert result["result"]["isError"]


def test_catalog_tilde_and_usage_isolation(env):
    client, data, *_ = env
    data["models.list"]["models"][0]["id"] = "~family/variant:free"
    result = run(m.inventory(client, "catalog", None, None, None, 0, 10, False, None))
    assert "demo/~family/variant:free" in [x["id"] for x in result["models"]]
    assert not m.ref("demo/../../test")


def test_unknown_rpc_denied(env):
    client = OpenClawClient(make_config())
    with pytest.raises(OpenClawError, match="METHOD_DENIED"):
        run(client._model_rpc("config.set", {}))
