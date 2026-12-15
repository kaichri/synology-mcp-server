"""Synthetic OpenClaw RPC, real registry/CAS and the CK OAuth transport."""
import asyncio
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import openclaw_client as oc
import openclaw_resources as resources
from openclaw_models import actor
from server import openclaw_topics_get, openclaw_topics_update, openclaw_resource_update
from test_oauth import apps, config, password_hash, rpc_response, tokens, tools_list

CHAT = "-1001234567890"
TOKEN = "123456:" + "x" * 36
CREATE = dict(operation="create", slug="energy", name="⚡ Energie")


def change(**kw):
    return asyncio.run(openclaw_topics_update(**kw))


def inventory(icons=False):
    return asyncio.run(openclaw_topics_get(icons))


def approved(**kw):
    plan = change(**kw)
    assert plan["ok"] and plan["dryRun"], plan
    return dict(kw, dry_run=False, plan_id=plan["plan_id"], expected_revision=plan["expected_revision"])


@pytest.fixture
def forum(tmp_path, monkeypatch):
    example = json.loads(Path("openclaw-resources.example.json").read_text(encoding="utf-8"))
    spec = next(row for row in example["resources"] if row["id"] == resources.TOPICS)
    topics = tmp_path / "topics.json"
    topics.write_bytes(Path("telegram-topics.example.json").read_bytes())
    spec["path"] = str(topics)
    registry = tmp_path / "resources.json"
    registry.write_text(json.dumps(dict(version=1, resources=[spec], allowedReadRoots=[str(tmp_path)],
                                        allowedWriteRoots=[str(tmp_path)], backupDir=str(tmp_path / "backups"))))
    key = tmp_path / "key"
    key.write_text(TOKEN)
    key.chmod(0o600)
    for k, v in dict(URL="http://127.0.0.1:18789", GATEWAY_TOKEN="example", ALLOW_WRITE="true",
                     ALLOW_RESOURCE_WRITE="true", TELEGRAM_BOT_TOKEN_FILE=key, TELEGRAM_TOPICS_FILE=topics,
                     RESOURCES_REGISTRY=registry, ALLOWED_TELEGRAM_CHAT_IDS=CHAT, ALLOWED_AGENTS="main").items():
        monkeypatch.setenv("OPENCLAW_" + k, str(v))
    monkeypatch.setattr(resources, "TOPIC_DATA", tmp_path)
    marker = actor.set("synthetic")
    job = dict(id="sample", name="Monitor", enabled=False, configRevision="v1", agentId="main",
               schedule=dict(kind="every", everyMs=3600000), payload=dict(kind="agentTurn", message="hello"),
               delivery=dict(mode="none"), sessionTarget="isolated", wakeMode="now")
    f = SimpleNamespace(allowed=True, chat=CHAT, bot=123456, calls=[], jobs={"sample": job},
                        job=job, timeout=False, key=key, topics=topics, overrides={}, fail_job=None)

    async def rpc(self, method, params, timeout):
        if method == "config.get":
            group = {"topics": f.overrides}
            return {"hash": "stable", "sourceConfig": {"channels": {
                "telegram": {"groupPolicy": "allowlist", "groups": {CHAT: group}}}}}
        if method == "channels.status":
            return {"channelAccounts": {"telegram": [{"probe": {"bot": {"id": f.bot}}}]}}
        if method == "status":
            return {"sessions": {"recent": [{"key": f"agent:test:telegram:group:{CHAT}:topic:42",
                                             "updatedAt": 4102444800000},
                                            {"key": "agent:test:telegram:group:-1009999999:topic:77"}]}}
        if method == "cron.list":
            return {"jobs": deepcopy(list(f.jobs.values()))}
        if method == "cron.get":
            return deepcopy(f.jobs[params["id"]])
        if method == "cron.update":
            if params["id"] == f.fail_job:
                raise oc.OpenClawError("OPENCLAW_TIMEOUT", "unknown")
            current = f.jobs[params["id"]]
            assert current["configRevision"] == params["expectedConfigRevision"]
            if "delivery" in params["patch"]:
                current["delivery"].update(params["patch"]["delivery"])
            current.update({k: v for k, v in params["patch"].items() if k != "delivery"})
            current["configRevision"] += "x"
            return current
        if method == "cron.add":
            f.jobs["new"] = dict(params, id="new", configRevision="v1")
            return {"job": f.jobs["new"], "created": True}
        raise AssertionError(method)

    def post(self, method, params):
        if method not in {"getMe", "getForumTopicIconStickers"}:
            assert params["chat_id"] == CHAT
        f.calls.append((method, params))
        if f.timeout and method == "createForumTopic":
            raise oc.OpenClawError("TELEGRAM_UNKNOWN", TOKEN)
        return {"getMe": dict(id=123456, is_bot=True), "getChat": dict(id=int(f.chat), type="supergroup", is_forum=True),
                "getChatMember": dict(user={"id": 123456}, status="administrator", can_manage_topics=f.allowed),
                "getForumTopicIconStickers": [{"custom_emoji_id": "15", "emoji": "⚡", "file_id": TOKEN}],
                "createForumTopic": {"message_thread_id": 42, "name": params.get("name")},
                "closeForumTopic": True, "editForumTopic": True, "reopenForumTopic": True}[method]

    monkeypatch.setattr(oc.OpenClawClient, "_send_rpc", rpc)
    monkeypatch.setattr(oc.TelegramForum, "_post", post)
    yield f
    actor.reset(marker)


def creates(f):
    return sum(method == "createForumTopic" for method, _ in f.calls)


def test_create_register_and_explicit_delivery(forum):
    before = deepcopy(forum.job)
    args = approved(**CREATE, job_ids=["sample"], activate_delivery=True, icon_id="15")
    assert creates(forum) == 0 and forum.job == before
    result = change(**args)
    assert result["ok"] and result["threadId"] == 42
    assert forum.job["delivery"]["to"] == CHAT + ":topic:42" and not forum.job["enabled"]
    assert {k for k in before if before[k] != forum.job[k]} == {"delivery", "configRevision"}
    info = inventory(True)
    assert info["consistent"] and info["icons"] == [{"id": "15", "emoji": "⚡"}]
    assert info["topics"][-1]["jobs"][0]["id"] == "sample"
    assert info["topics"][-1]["lastTelegramObservation"]["status"] == "open"
    assert not change(**args)["ok"] and creates(forum) == 1


@pytest.mark.parametrize("field,value", [("allowed", False), ("bot", 987654), ("chat", "-10098765432")])
def test_identity_and_permission(forum, field, value):
    setattr(forum, field, value)
    result = change(**CREATE)
    assert not result["ok"] and creates(forum) == 0
    if field == "allowed":
        assert "Manage Topics" in result["setup"]


@pytest.mark.parametrize("setting,value", [("ALLOW_WRITE", "false"), ("ALLOW_RESOURCE_WRITE", "false"),
                                            ("ALLOWED_TELEGRAM_CHAT_IDS", "-1009988776655")])
def test_disabled_and_unauthorized(forum, monkeypatch, setting, value):
    monkeypatch.setenv("OPENCLAW_" + setting, value)
    assert not change(**CREATE)["ok"] and not forum.calls


def test_conflicts_revision_actor_and_ticket(forum):
    for override in (dict(name="PORTFOLIO"), dict(slug="portfolio"), dict(name=TOKEN), dict(slug="system")):
        assert not change(**{**CREATE, **override})["ok"]
    args = approved(**CREATE)
    marker = actor.set("different")
    assert not change(**args)["ok"]
    actor.reset(marker)
    assert not change(**{**args, "name": "Changed"})["ok"]
    forum.job["configRevision"] = "new"
    assert change(**args)["error"]["code"] == "REVISION_CONFLICT"
    assert creates(forum) == 0


def test_timeout_persistent_reconciliation_and_redaction(forum, caplog):
    forum.timeout = True
    args = approved(**CREATE)
    result = change(**args)
    assert result["creation"]["outcome"] == "unknown"
    assert TOKEN not in str(result) + caplog.text
    assert not change(**args)["ok"] and not change(**CREATE)["ok"]
    assert not change(**{**CREATE, "slug": "duplicate"})["ok"]
    info = inventory()
    assert [row["threadId"] for row in info["unregistered"]] == [42]
    reg = {**CREATE, "operation": "register"}
    assert not change(**reg, thread_id=77)["ok"]
    assert change(**approved(**reg, thread_id=42))["ok"]
    assert creates(forum) == 1 and not inventory()["pendingCreates"]


@pytest.mark.parametrize("operation", ["create", "rename"])
def test_resume_registry_failure_without_remote_replay(forum, monkeypatch, operation):
    kw = dict(CREATE, operation=operation, slug="energy" if operation == "create" else "crypto")
    args = approved(**kw)
    original = resources.update_resource
    with monkeypatch.context() as m:
        m.setattr(resources, "update_resource", lambda *a, **k: original(*a, **k) if k.get("dry_run") else {"ok": False})
        result = change(**args)
        assert not result["ok"] and result["completed"] == ["telegram"]
    if operation == "create":
        assert inventory()["pendingCreates"]["energy"]["threadId"] == 42
    assert change(**approved(**kw))["ok"]
    assert sum(m in {"createForumTopic", "editForumTopic"} for m, _ in forum.calls) == 1


def test_protected_close_reopen_move_detach_unregister(forum):
    for slug in ("general", "system"):
        assert not change(operation="close", slug=slug)["ok"]
    forum.overrides["3"] = {"enabled": True}
    assert not change(operation="unregister", slug="crypto")["ok"]
    forum.overrides.clear()
    assign = dict(operation="assign", slug="portfolio", job_ids=["sample"])
    assert change(**approved(**assign))["ok"]
    assert forum.job["delivery"]["mode"] == "none"
    assert change(**approved(**assign, activate_delivery=True, enable_jobs=True))["ok"]
    assert forum.job["enabled"]
    assert not change(operation="unregister", slug="portfolio")["ok"]
    close = approved(operation="close", slug="portfolio")
    assert change(**close)["error"]["code"] == "CONFIRM_ACTIVE_REQUIRED"
    assert change(**close, confirm_active=True)["ok"]
    assert not change(**close, confirm_active=True)["ok"]
    assert change(**approved(operation="reopen", slug="portfolio"))["ok"]
    assert change(**approved(**dict(assign, slug="crypto")))["ok"]
    assert forum.job["delivery"]["to"].endswith(":3")
    assert change(**approved(operation="unassign", slug="crypto", job_ids=["sample"]))["ok"]
    assert forum.job["delivery"].get("to") is None
    assert change(**approved(operation="unregister", slug="crypto"))["ok"]
    assert not any("delete" in m.lower() for m, _ in forum.calls)
    assert not asyncio.run(openclaw_resource_update(resources.TOPICS, "invalid", {}))["ok"]


def test_create_with_job(forum):
    new = {k: forum.job[k] for k in ("payload", "schedule")}
    new.update(agent_id="main", name="New monitor")
    assert not change(**CREATE, new_job=dict(new, delivery={"to": "other"}))["ok"]
    args = approved(**CREATE, new_job=new, activate_delivery=True, enable_jobs=True)
    assert change(**args)["ok"]
    assert forum.jobs["new"]["delivery"]["to"] == CHAT + ":topic:42"


def test_second_job_conflict_keeps_verified_topic(forum):
    forum.jobs["second"] = dict(forum.job, id="second", name="Second")
    forum.fail_job = "second"
    result = change(**approved(**CREATE, job_ids=["sample", "second"], activate_delivery=True))
    assert not result["ok"] and "sample" in result["completed"]
    assert inventory()["topics"][-1]["threadId"] == 42
    forum.fail_job = None
    assert change(**approved(operation="assign", slug="energy", job_ids=["second"], activate_delivery=True))["ok"]
    assert creates(forum) == 1


def test_wire_scopes_and_lan(forum, apps):
    lan, public, _ = apps

    def request(client, token, tool, args):
        _, headers = tools_list(client, token)
        return rpc_response(client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": tool, "arguments": args}}))["result"]

    assert request(lan, None, "openclaw_topics_get", {})["isError"]
    assert request(public, "test-only-legacy-token", "openclaw_topics_update", CREATE)["isError"]
    assert request(public, "test-only-legacy-token", "openclaw_topics_get", {})["isError"]
    read = tokens(public, scope="mcp:read")["access_token"]
    result = request(public, read, "openclaw_topics_get", {})
    assert json.loads(result["content"][0]["text"])["ok"]
    token = tokens(public, scope="mcp:read mcp:write offline_access")["access_token"]
    assert request(public, token, "openclaw_topics_update", dict(CREATE, chat_id="other"))["isError"]
    plan = request(public, token, "openclaw_topics_update", CREATE)
    assert json.loads(plan["content"][0]["text"])["dryRun"] and not creates(forum)



@pytest.mark.parametrize("op", ["create", "rename"])
def test_crash_after_registry_commit(forum, monkeypatch, op):
    async def unavailable(*args):
        raise OSError("interruption")

    kw = dict(CREATE, operation=op, slug="portfolio" if op == "rename" else "energy")
    with monkeypatch.context() as m:
        m.setattr(resources.ForumWorkflow, "verify", unavailable)
        result = change(**approved(**kw))
        assert not result["ok"]
    assert change(**approved(**kw))["ok"]
    assert sum(m in {"createForumTopic", "editForumTopic"} for m, _ in forum.calls) == 1
    assert inventory()["consistent"]


def test_missing_secret_keeps_inventory(forum):
    forum.key.unlink()
    info = inventory()
    assert info["ok"] and info["permissions"]["can_manage_topics"] is None
    assert info["telegramError"] == "BOT_SECRET_UNAVAILABLE"
    assert not change(**CREATE)["ok"]


def test_replay_and_cross_job_revision(forum):
    args = approved(operation="close", slug="portfolio")
    assert change(**args)["ok"]
    assert not change(**args)["ok"]
    args = approved(operation="assign", slug="crypto", job_ids=["sample"])
    forum.job["configRevision"] = "changed"
    assert change(**args)["error"]["code"] == "REVISION_CONFLICT"


def test_bot_transport_no_retry_or_secret(monkeypatch, tmp_path, caplog):
    import http.client

    path = tmp_path / "token"
    path.write_text(TOKEN)
    path.chmod(0o600)
    monkeypatch.setenv("OPENCLAW_TELEGRAM_BOT_TOKEN_FILE", str(path))
    calls = []

    def fail(self, method, url, body, headers):
        assert self.host == "api.telegram.org" and method == "POST"
        calls.append(method)
        raise TimeoutError(url)

    monkeypatch.setattr(http.client.HTTPSConnection, "request", fail)
    bot = oc.TelegramForum(CHAT)
    with pytest.raises(oc.OpenClawError) as error:
        asyncio.run(bot.call("createForumTopic", name="Example"))
    assert error.value.code == "TELEGRAM_UNKNOWN"
    assert TOKEN not in str(error.value) + repr(bot) + caplog.text
    for method, params in [("deleteForumTopic", {}), ("getChat", {"chat_id": "unexpected"})]:
        with pytest.raises(oc.OpenClawError):
            asyncio.run(bot.call(method, **params))
    assert calls == ["POST"]


def test_protect_failure_route_and_block_parallel_writes(forum):
    forum.job.update(enabled=True, failureAlert={"channel": "telegram", "to": CHAT + ":topic:2"})
    assert not change(operation="unregister", slug="portfolio")["ok"]
    plan = change(operation="close", slug="portfolio")
    assert plan["requiresConfirmActive"] and plan["activeDeliveries"][0]["via"] == "failureAlert"
    with resources.TOPIC_LOCK:
        assert change(**CREATE)["error"]["code"] == "TOPIC_BUSY"
        assert asyncio.run(oc.call_openclaw("cron_remove", job_id="sample"))["error"]["code"] == "TOPIC_BUSY"
