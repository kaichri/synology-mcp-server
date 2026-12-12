"""Deterministic unit and security tests for Telegram forum topics routing and registry."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

import openclaw_client as oc
import openclaw_resources as ocr


SAMPLE_TOPICS = {
    "schemaVersion": 1,
    "groups": [
        {
            "id": "openclaw",
            "name": "OpenClaw",
            "chatId": "-1001234567890",
            "enabled": True,
            "topics": [
                {"id": "general", "name": "Allgemein", "threadId": 1, "enabled": True, "isGeneral": True},
                {"id": "portfolio", "name": "Portfolio", "threadId": 10, "enabled": True, "isGeneral": False},
                {"id": "crypto", "name": "Crypto", "threadId": 20, "enabled": True, "isGeneral": False},
                {"id": "disabled-topic", "name": "Disabled", "threadId": 99, "enabled": False, "isGeneral": False},
            ],
        }
    ],
}


def _make_config(tmp_path: Path, *, allowed_chats: str = "111222333,-1001234567890", topics_data: dict | None = SAMPLE_TOPICS) -> oc.OpenClawConfig:
    topics_reg = oc.TelegramTopicsRegistry()
    if topics_data is not None:
        tf = tmp_path / "telegram-topics.json"
        tf.write_text(json.dumps(topics_data), encoding="utf-8")
        topics_reg = oc.TelegramTopicsRegistry.from_file(str(tf))
    return oc.OpenClawConfig(
        rpc_url="http://192.168.1.50:18789/api/v1/admin/rpc",
        token="test-token",
        allow_write=True,
        allowed_telegram_chat_ids=frozenset(x.strip().removeprefix("telegram:") for x in allowed_chats.split(",") if x.strip()),
        allowed_agents=frozenset({"main"}),
        telegram_topics=topics_reg,
    )


def test_telegram_target_validation_accepts_legacy_dm_and_authorized_topics(tmp_path):
    cfg = _make_config(tmp_path)

    # Legacy private DM (bare and telegram:-prefixed)
    assert oc._validate_telegram_target("telegram", "111222333", cfg, "delivery") == ("telegram", "111222333")
    assert oc._validate_telegram_target("telegram", "telegram:111222333", cfg, "delivery") == ("telegram", "111222333")

    # Logical topic IDs (plain, topic: prefix, and via delivery.target)
    assert oc._validate_telegram_target("telegram", "portfolio", cfg, "delivery") == ("telegram", "-1001234567890:topic:10")
    assert oc._validate_telegram_target("telegram", "topic:crypto", cfg, "delivery") == ("telegram", "-1001234567890:topic:20")
    assert oc._validate_telegram_target("telegram", "general", cfg, "delivery") == ("telegram", "-1001234567890:topic:1")
    assert oc._validate_delivery({"mode": "announce", "channel": "telegram", "target": "portfolio"}, cfg) == {
        "mode": "announce", "channel": "telegram", "to": "-1001234567890:topic:10",
    }

    # Explicit canonical supergroup:topic:threadId & supergroup + threadId
    assert oc._validate_telegram_target("telegram", "-1001234567890:topic:10", cfg, "delivery") == ("telegram", "-1001234567890:topic:10")
    assert oc._validate_telegram_target("telegram", "telegram:-1001234567890:topic:10", cfg, "delivery") == ("telegram", "-1001234567890:topic:10")
    assert oc._validate_telegram_target("telegram", "-1001234567890", cfg, "delivery", thread_id=10) == ("telegram", "-1001234567890:topic:10")


@pytest.mark.parametrize("bad_to,bad_tid", [
    ("999888777", None),                      # unauthorized private chat
    ("telegram:999888777", None),             # unauthorized prefixed private chat
    ("-1009999999999:topic:10", None),        # unauthorized supergroup
    ("-1001234567890:topic:777", None),       # unregistered topic in authorized group
    ("-1001234567890:topic:99", None),        # disabled topic
    ("disabled-topic", None),                 # disabled logical topic
    ("unknown-topic", None),                  # unknown logical topic
    ("-1001234567890", None),                 # bare supergroup without threadId (unrouted broadcast)
    ("-1001234567890:topic:0", None),         # invalid threadId 0
    ("-1001234567890:topic:-5", None),        # negative threadId
    ("111222333", 10),                        # private DM with threadId
    ("portfolio", 20),                        # conflicting threadId
    ("-1001234567890:topic:10\nEvil", None),  # newline injection
    ("portfolio; rm -rf /", None),            # shell injection attempt
    ("https://evil.example/hook", None),      # URL injection
])
def test_telegram_target_validation_rejects_unauthorized_and_malformed_targets(tmp_path, bad_to, bad_tid):
    cfg = _make_config(tmp_path)
    with pytest.raises(oc.OpenClawError):
        oc._validate_telegram_target("telegram", bad_to, cfg, "delivery", thread_id=bad_tid)


def test_resource_update_cannot_bypass_admin_group_allowlist(tmp_path, monkeypatch):
    configs_dir = tmp_path / "job-configs"
    configs_dir.mkdir()
    topics_file = configs_dir / "telegram-topics.json"
    topics_file.write_text(json.dumps(SAMPLE_TOPICS, indent=2) + "\n", encoding="utf-8")

    ex = json.loads((Path(__file__).resolve().parent.parent / "openclaw-resources.example.json").read_text(encoding="utf-8"))
    topic_schema = next(r["schema"] for r in ex["resources"] if r["id"] == "telegram-topics.config")

    reg_path = tmp_path / "openclaw-resources.json"
    reg_path.write_text(json.dumps({
        "version": 1,
        "allowedReadRoots": [str(configs_dir)],
        "allowedWriteRoots": [str(configs_dir)],
        "backupDir": str(configs_dir / ".backups"),
        "lockDir": str(configs_dir / ".locks"),
        "resources": [{
            "id": "telegram-topics.config",
            "name": "Telegram Topics",
            "kind": "config",
            "jobs": [],
            "path": str(topics_file),
            "readable": True,
            "writable": True,
            "maxBytes": 32768,
            "semanticValidator": "telegram-topics-v1",
            "schema": topic_schema,
        }],
    }), encoding="utf-8")

    monkeypatch.setenv("OPENCLAW_RESOURCES_REGISTRY", str(reg_path))
    monkeypatch.setenv("OPENCLAW_ALLOW_RESOURCE_WRITE", "true")
    monkeypatch.setenv("OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS", "111222333,-1001234567890")

    got = ocr.get_resource("telegram-topics.config")
    assert got["ok"] is True
    assert "content" not in got
    rev = got["revision"]

    # 1. Attempting to add an unauthorized group MUST fail with group_not_authorized
    rogue = json.loads(json.dumps(SAMPLE_TOPICS))
    rogue["groups"].append({
        "id": "evil",
        "name": "Evil Group",
        "chatId": "-1009999999999",
        "enabled": True,
        "topics": [{"id": "leak", "name": "Leak", "threadId": 2, "enabled": True}],
    })
    denied = ocr.update_resource("telegram-topics.config", rev, rogue)
    assert denied["ok"] is False
    assert denied["error"]["code"] == "group_not_authorized"

    # 2. Marking isGeneral=true with threadId != 1 fails
    bad_gen = json.loads(json.dumps(SAMPLE_TOPICS))
    bad_gen["groups"][0]["topics"][1]["isGeneral"] = True
    assert ocr.update_resource("telegram-topics.config", rev, bad_gen)["error"]["code"] == "validation_error"

    # 3. Adding a new topic inside the ALREADY authorized group succeeds atomically with backup
    extended = json.loads(json.dumps(SAMPLE_TOPICS))
    extended["groups"][0]["topics"].append({"id": "alerts", "name": "Alerts", "threadId": 55, "enabled": True, "isGeneral": False})
    ok = ocr.update_resource("telegram-topics.config", rev, extended)
    assert ok["ok"] is True and ok["updated"] is True and "backupCreated" in ok


def test_cron_list_get_and_update_enrich_and_normalize_topic_delivery(tmp_path):
    cfg = _make_config(tmp_path)
    sent_requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        sent_requests.append(body)
        m = body["method"]
        if m == "cron.list":
            return httpx.Response(200, json={
                "id": body["id"], "ok": True,
                "payload": {
                    "jobs": [
                        {
                            "id": "job-1", "name": "Markt-Kurse", "enabled": True,
                            "schedule": {"kind": "cron", "expr": "0 8-20/2 * * 1-5", "tz": "Europe/Vienna"},
                            "sessionTarget": "isolated", "wakeMode": "now", "agentId": "main",
                            "payload": {"kind": "agentTurn", "message": "check"},
                            "delivery": {"mode": "announce", "channel": "telegram", "to": "-1001234567890:topic:10"},
                            "configRevision": "sha256:rev1",
                        },
                        {
                            "id": "job-2", "name": "Legacy DM", "enabled": True,
                            "schedule": {"kind": "cron", "expr": "0 8 * * *", "tz": "Europe/Vienna"},
                            "sessionTarget": "isolated", "wakeMode": "now", "agentId": "main",
                            "payload": {"kind": "agentTurn", "message": "check"},
                            "delivery": {"mode": "announce", "channel": "telegram", "to": "telegram:111222333"},
                            "configRevision": "sha256:rev2",
                        },
                    ]
                },
            })
        if m == "cron.get" and len(sent_requests)>1 and sent_requests[-2]["method"]=="cron.update":
            return httpx.Response(200,json={"id":body["id"],"ok":True,"payload":{
                "id":"job-1","delivery":sent_requests[-2]["params"]["patch"]["delivery"],"configRevision":"sha256:rev2"}})
        if m == "cron.get":
            return httpx.Response(200, json={
                "id": body["id"], "ok": True,
                "payload": {
                    "id": "job-1", "name": "Markt-Kurse", "enabled": True,
                    "schedule": {"kind": "cron", "expr": "0 8-20/2 * * 1-5", "tz": "Europe/Vienna"},
                    "sessionTarget": "isolated", "wakeMode": "now", "agentId": "main",
                    "payload": {"kind": "agentTurn", "message": "check"},
                    "delivery": {"mode": "announce", "channel": "telegram", "to": "111222333"},
                    "configRevision": "sha256:rev1",
                },
            })
        if m == "cron.update":
            patched_delivery = body["params"]["patch"]["delivery"]
            return httpx.Response(200, json={
                "id": body["id"], "ok": True,
                "payload": {
                    "id": "job-1", "name": "Markt-Kurse", "enabled": True,
                    "delivery": patched_delivery,
                    "configRevision": "sha256:rev2",
                },
            })
        raise AssertionError(f"Unexpected method {m}")

    client = oc.OpenClawClient(cfg, transport=httpx.MockTransport(handler))

    # 1. cron_list enriches topic & legacy DM metadata
    listed = asyncio.run(client.cron_list())
    j1, j2 = listed["result"]["jobs"]
    assert j1["delivery"]["target"] == "portfolio"
    assert j1["delivery"]["groupName"] == "OpenClaw"
    assert j1["delivery"]["topicName"] == "Portfolio"
    assert j1["delivery"]["threadId"] == 10
    assert j1["delivery"]["targetValid"] is True
    assert j2["delivery"]["target"] == "private-dm"
    assert j2["delivery"]["targetValid"] is True

    # 2. cron_update using logical target="portfolio" normalizes outgoing RPC to canonical "-1001234567890:topic:10"
    updated = asyncio.run(client.cron_update(
        job_id="job-1",
        patch={"delivery": {"mode": "announce", "channel": "telegram", "target": "portfolio"}},
    ))
    update_req = next(r for r in sent_requests if r["method"] == "cron.update")
    assert update_req["params"]["patch"]["delivery"] == {
        "mode": "announce", "channel": "telegram", "to": "-1001234567890:topic:10",
    }
    assert updated["result"]["delivery"]["target"] == "portfolio"
    assert updated["result"]["delivery"]["topicName"] == "Portfolio"
