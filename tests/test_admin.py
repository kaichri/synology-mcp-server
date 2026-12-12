# ruff: noqa: F811
import json

import httpx
import pytest

import openclaw_models as m
from openclaw_client import OpenClawError
from test_models import env, A, B, C  # noqa: F401
from test_oauth import apps, config, password_hash, rpc_response, tokens, tools_list  # noqa: F401
from test_openclaw import run, sample_job
from test_openclaw_telegram_topics import _make_config


def change(client, plan=None, primary=C):
    return run(m.update(client, "r", {"primary": primary}, "defaults", plan is None, plan))


@pytest.mark.parametrize("reason", ["replay", "tamper", "timeout", "identity", "race"])
def test_one_use(env, reason, monkeypatch):
    client, data, _, writes = env
    plan = change(client)["plan_id"]
    assert not writes
    if reason == "timeout":
        monkeypatch.setattr(m.time, "time", lambda: 10**12)
    if reason == "identity":
        m.actor.set("another")
    if reason == "replay":
        change(client, plan)
        data["config.get"]["hash"] = "r"
        data["config.get"]["sourceConfig"]["agents"]["defaults"]["model"]["primary"] = A
    if reason == "race":
        data["config.get"]["hash"] = "different"
    with pytest.raises(OpenClawError):
        change(client, plan, A if reason == "tamper" else C)
    assert len(writes) == int(reason == "replay")


def test_rollback(env):
    client, data, _, writes = env
    applied = change(client, change(client)["plan_id"])
    args = (client, "new", {"rollback_id": applied["rollback_id"]}, "rollback")
    preview = run(m.update(*args, True, None))
    assert preview["after"]["defaults"]["primary"] == A
    run(m.update(*args, False, preview["plan_id"]))
    assert len(writes) == 2 and data["config.get"]["sourceConfig"]["agents"]["defaults"]["model"]["primary"] == A


def test_real_oauth_flow(apps, env, monkeypatch):  # noqa: F811
    client, data, _, writes = env
    monkeypatch.setattr(m, "OpenClawClient", lambda cfg: client)
    monkeypatch.setattr(m.OpenClawConfig, "from_env", lambda: client.config)
    public = apps[1]

    def invoke(scope):
        _, headers = tools_list(public, tokens(public, scope=scope)["access_token"])

        def call(name, **args):
            result = rpc_response(
                public.post(
                    "/mcp",
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": args},
                    },
                )
            )["result"]
            return result if result.get("isError") else json.loads(result["content"][0]["text"])

        return call

    read = invoke("mcp:read")
    write = invoke("mcp:read mcp:write")
    args = dict(changes={"primary": C}, expected_revision="r")
    assert read("openclaw_models_update", **args)["isError"]
    data["models.authStatus"]["providers"][0]["profiles"][0].update(profileId="hidden", email="owner@example.com")
    assert read("openclaw_models_get", view="profiles")["profiles"][0]["email"] == "owner@example.com"
    plan = write("openclaw_models_update", **args)
    assert plan["ok"] and not writes
    assert write("openclaw_models_update", **args, dry_run=False, plan_id=plan["plan_id"])["healthy"]
    assert len(writes) == 1


def test_no_profile_leak(env):
    client, data, *_ = env
    data["models.authStatus"]["providers"][0]["profiles"] = [
        dict(profileId="private", type="oauth", email="owner@example.com", status="expired", token="never-return"),
        dict(profileId="second", type="oauth", status="ok"),
    ]
    result, _ = run(m.profiles(client))
    assert "private" not in json.dumps(result) and "never-return" not in json.dumps(result)
    order = [x["id"] for x in result]
    with pytest.raises(OpenClawError):
        run(m.update(client, "r", {"profiles": order}, "order:demo", True, None))
    preview = run(m.update(client, "r", {"profiles": order[::-1]}, "order:demo", True, None))
    assert preview["after"]["order"]["demo"] == order[::-1]
    m.actor.set(None)
    with pytest.raises(OpenClawError):
        run(m.profiles(client))


def test_isolated_probe(env):
    client, data, *_ = env
    args = (client, C, "low", True)
    with pytest.raises(OpenClawError, match="ISOLATION"):
        run(m.qualify(*args, False, None))
    data["config.get"]["sourceConfig"]["plugins"] = {
        "entries": {"llm-task": {"enabled": True, "llm": {"allowModelOverride": True}}}
    }
    sent = []

    def mock(req):
        sent.append(json.loads(req.content))
        assert req.url.path == "/tools/invoke" and "never-return" not in req.content.decode()
        return httpx.Response(
            200, json={"ok": True, "result": {"details": {"json": {"check": 7}, "provider": "demo", "model": "c"}}}
        )

    client._transport = httpx.MockTransport(mock)
    plan = run(m.qualify(*args, False, None))
    assert not sent
    assert run(m.qualify(*args, True, plan["plan_id"]))["actualModel"] == C
    with pytest.raises(OpenClawError):
        run(m.qualify(*args, True, plan["plan_id"]))
    assert len(sent) == 1 and sent[0]["tool"] == "llm-task"


@pytest.mark.parametrize("origin", ["ck", "api", "agent", "telegram", "cli"])
def test_native_lifecycle(env, tmp_path, origin):
    client, data, *_ = env
    client.config = _make_config(tmp_path)
    job = sample_job(effectiveAgentId="main", creator={"type": origin}, extra={"future": 1})
    if origin == "ck":
        job.update(declarationKey="test", agentId="main")
    if origin == "telegram":
        job["delivery"] = dict(
            mode="announce", channel="telegram", to=client.config.telegram_topics.by_id["crypto"].chat_id, threadId=20
        )
    job["payload"]["toolsAllow"] = ["*"]
    data["cron.get"] = job
    data["cron.list"] = {"jobs": [job]}
    data["cron.run"] = {"enqueued": True}
    data["cron.remove"] = {"removed": True}
    assert run(client.cron_list())["result"]["jobs"]
    assert run(client.cron_get("job-1"))["job"]["extra"] == job["extra"]
    for i, patch in enumerate(
        [
            {"name": "new"},
            {"payload": {"message": "new"}},
            {"schedule": {"expr": "1 2 * * *"}},
            {"payload": {"model": C, "thinking": "low"}},
            {"delivery": {"mode": "announce", "channel": "telegram", "target": "portfolio"}},
            {"enabled": True},
            {"enabled": False},
        ]
    ):
        data["cron.get"]["configRevision"] = "v" + str(i)
        assert run(client.cron_update(job_id="job-1", patch=patch, dry_run=True))["valid"]
        saved = run(client.cron_update(job_id="job-1", patch=patch))["result"]
        assert saved["extra"] == job["extra"] and saved["creator"] == job["creator"]
        assert saved.get("agentId") == job.get("agentId")
    assert run(client.cron_run(job_id="job-1"))["result"]["enqueued"]
    assert run(client.cron_remove("job-1"))["result"]["removed"]


def test_unsafe_repair(env):
    client, data, *_ = env
    client.config = _make_config_for_agent()
    data["cron.get"].update(agentId="denied", enabled=True)
    with pytest.raises(OpenClawError):
        run(client.cron_run(job_id="job-1"))
    assert run(client.cron_update(job_id="job-1", patch={"enabled": False}, dry_run=True))["valid"]
    assert run(client.cron_update(job_id="job-1", patch={"agentId": "main"}, dry_run=True))["valid"]
    with pytest.raises(OpenClawError):
        run(client.cron_update(job_id="job-1", patch={"payload": {"toolsAllow": ["*"]}}, dry_run=True))


def _make_config_for_agent():
    from test_openclaw import make_config

    return make_config(allowed_agents=frozenset({"main"}))


def test_no_external_per_model_file(env, monkeypatch):
    client, data, *_ = env
    monkeypatch.setattr(m, "policy", lambda: {})
    rows = data["models.list"]["models"]
    for row in rows:
        row.update(provider="openai", agentRuntime={"id": "codex"})
    data["models.authStatus"]["providers"][0].update(provider="openai")
    data["config.get"]["sourceConfig"]["agents"]["defaults"]["model"] = {
        "primary": "openai/a",
        "fallbacks": ["openai/b"],
    }
    assert change(client, change(client, primary="openai/c")["plan_id"], "openai/c")["healthy"]
