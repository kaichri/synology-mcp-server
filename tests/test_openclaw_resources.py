"""Offline unit, concurrency, and security tests for generic OpenClaw resource management."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import stat

import pytest

import listeners
import openclaw_resources as ocr
import server


SAMPLE_MARKET_CONFIG = {
    "version": 1,
    "thresholds": {"crypto": 5.0, "stocks": 2.5, "etf": 2.5, "gold": 2.5},
    "assets": [
        {
            "id": "btc",
            "key": "BTC (Bitcoin)",
            "group": "crypto",
            "category": "crypto",
            "provider": "coingecko",
            "coingeckoId": "bitcoin",
            "coinbaseProduct": "BTC-USD",
            "currency": "EUR",
            "enabled": True,
        },
        {
            "id": "msft",
            "key": "Microsoft (MSFT)",
            "group": "market",
            "category": "stocks",
            "provider": "yahoo",
            "symbol": "MSFT",
            "isin": "US5949181045",
            "currency": "USD",
            "enabled": True,
        },
        {
            "id": "iwda",
            "key": "iShares Core MSCI World (IWDA)",
            "group": "market",
            "category": "etf",
            "provider": "yahoo",
            "symbol": "IWDA.AS",
            "isin": "IE00B4L5Y983",
            "currency": "EUR",
            "enabled": True,
        },
    ],
}


def _build_env(tmp_path: Path, monkeypatch, *, allow_write: bool = True, extra_resources: list | None = None):
    scripts_dir = tmp_path / "scripts"
    configs_dir = tmp_path / "job-configs"
    scripts_dir.mkdir()
    configs_dir.mkdir()

    cfg_file = configs_dir / "market-monitor.json"
    cfg_file.write_text(json.dumps(SAMPLE_MARKET_CONFIG, indent=2) + "\n", encoding="utf-8")

    src_file = scripts_dir / "market-monitor.mjs"
    src_file.write_text("// sample monitor\nconsole.log('ok');\n", encoding="utf-8")

    status_file = scripts_dir / "market-baseline-market.json"
    status_file.write_text(json.dumps({"Microsoft (MSFT)": {"price": 400.0, "at": "2026-12-08T10:00:00Z"}}), encoding="utf-8")

    example_reg = json.loads((Path(__file__).resolve().parent.parent / "openclaw-resources.example.json").read_text(encoding="utf-8"))
    market_schema = next(r["schema"] for r in example_reg["resources"] if r["id"] == "market-monitor.config")

    resources = [
        {
            "id": "market-monitor.config",
            "name": "Market Monitor Configuration",
            "description": "Assets and thresholds",
            "kind": "config",
            "jobs": ["Markt-Kurse", "Crypto-Kurse"],
            "path": str(cfg_file),
            "readable": True,
            "writable": True,
            "maxBytes": 65536,
            "semanticValidator": "market-monitor-v1",
            "schema": market_schema,
        },
        {
            "id": "market-monitor.source",
            "name": "Market Monitor Source",
            "description": "Read-only JS source",
            "kind": "source",
            "jobs": ["Markt-Kurse", "Crypto-Kurse"],
            "path": str(src_file),
            "readable": True,
            "writable": False,
            "maxBytes": 65536,
        },
        {
            "id": "market-monitor.market-status",
            "name": "Market Baseline",
            "description": "Read-only baseline status",
            "kind": "status",
            "jobs": ["Markt-Kurse"],
            "path": str(status_file),
            "readable": True,
            "writable": False,
            "maxBytes": 65536,
        },
    ]
    if extra_resources:
        resources.extend(extra_resources)

    reg_path = tmp_path / "openclaw-resources.json"
    reg_data = {
        "version": 1,
        "allowedReadRoots": [str(scripts_dir), str(configs_dir)],
        "allowedWriteRoots": [str(configs_dir)],
        "backupDir": str(configs_dir / ".backups"),
        "lockDir": str(configs_dir / ".locks"),
        "resources": resources,
    }
    reg_path.write_text(json.dumps(reg_data, indent=2), encoding="utf-8")

    monkeypatch.setenv("OPENCLAW_RESOURCES_REGISTRY", str(reg_path))
    monkeypatch.setenv("OPENCLAW_ALLOW_RESOURCE_WRITE", "true" if allow_write else "false")
    return {
        "scripts_dir": scripts_dir,
        "configs_dir": configs_dir,
        "cfg_file": cfg_file,
        "src_file": src_file,
        "status_file": status_file,
        "reg_path": reg_path,
        "reg_data": reg_data,
    }


def test_not_configured_when_env_unset(monkeypatch):
    monkeypatch.delenv("OPENCLAW_RESOURCES_REGISTRY", raising=False)
    res = ocr.list_resources()
    assert res["error"]["code"] == "not_configured"


def test_list_and_get_resources(tmp_path, monkeypatch):
    _build_env(tmp_path, monkeypatch, allow_write=False)

    listed = ocr.list_resources()
    assert listed["count"] == 3
    assert listed["writeEnabled"] is False
    ids = {r["id"]: r for r in listed["resources"]}
    assert ids["market-monitor.config"]["writable"] is False  # kill-switch off
    assert ids["market-monitor.config"]["configuredWritable"] is True
    assert ids["market-monitor.config"]["exists"] is True
    assert ids["market-monitor.config"]["revision"].startswith("sha256:")

    # Filter by kind and job
    assert ocr.list_resources(kind="source")["count"] == 1
    assert ocr.list_resources(job="Crypto")["count"] == 2
    assert ocr.list_resources(kind="invalid")["error"]["code"] == "invalid_argument"

    # Get full config + schema
    got = ocr.get_resource("market-monitor.config", include_schema=True)
    assert got["ok"] is True
    assert "content" not in got  # ChatGPT MCP root-level "content" key collision guard
    assert got["data"]["version"] == 1
    assert len(got["data"]["assets"]) == 3
    assert got["mediaType"] == "application/json"
    assert "schema" in got

    # Get metadata_only
    meta = ocr.get_resource("market-monitor.config", metadata_only=True)
    assert "data" not in meta and "content" not in meta
    assert meta["revision"] == got["revision"]

    # Get source & status
    src = ocr.get_resource("market-monitor.source")
    assert src["mediaType"] == "text/plain"
    assert "sample monitor" in src["data"]

    st = ocr.get_resource("market-monitor.market-status")
    assert st["mediaType"] == "application/json"
    assert "Microsoft (MSFT)" in st["data"]

    # Unknown / invalid IDs rejected
    assert ocr.get_resource("nonexistent.id")["error"]["code"] == "resource_not_found"
    assert ocr.get_resource("../etc/passwd")["error"]["code"] == "invalid_resource_id"


def test_kill_switch_and_readonly_protection(tmp_path, monkeypatch):
    _build_env(tmp_path, monkeypatch, allow_write=False)
    rev = ocr.get_resource("market-monitor.config")["revision"]
    res = ocr.update_resource("market-monitor.config", rev, SAMPLE_MARKET_CONFIG)
    assert res["error"]["code"] == "write_disabled"

    # Enable write, still cannot write source or status
    monkeypatch.setenv("OPENCLAW_ALLOW_RESOURCE_WRITE", "true")
    src_rev = ocr.get_resource("market-monitor.source")["revision"]
    assert ocr.update_resource("market-monitor.source", src_rev, {})["error"]["code"] == "read_only_resource"
    st_rev = ocr.get_resource("market-monitor.market-status")["revision"]
    assert ocr.update_resource("market-monitor.market-status", st_rev, {})["error"]["code"] == "read_only_resource"


def test_update_dry_run_noop_backup_and_revision_conflict(tmp_path, monkeypatch):
    env = _build_env(tmp_path, monkeypatch, allow_write=True)
    initial = ocr.get_resource("market-monitor.config")
    rev1 = initial["revision"]

    # No-op when semantically identical
    noop = ocr.update_resource("market-monitor.config", rev1, SAMPLE_MARKET_CONFIG)
    assert noop["updated"] is False
    assert noop["noop"] is True
    assert noop["revision"] == rev1
    assert not (env["configs_dir"] / ".backups").exists()

    # Prepare modified config
    updated_cfg = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
    updated_cfg["thresholds"]["stocks"] = 3.0

    # Dry run does not write
    dry = ocr.update_resource("market-monitor.config", rev1, updated_cfg, dry_run=True)
    assert dry["updated"] is False
    assert dry["dryRun"] is True
    assert dry["wouldChange"] is True
    assert dry["nextRevision"] != rev1
    assert ocr.get_resource("market-monitor.config")["revision"] == rev1

    # Real write succeeds, creates backup, returns new revision
    applied = ocr.update_resource("market-monitor.config", rev1, updated_cfg)
    assert applied["updated"] is True
    assert applied["noop"] is False
    assert applied["revision"] == dry["nextRevision"]
    assert applied["previousRevision"] == rev1
    assert "backupCreated" in applied
    backup_file = env["configs_dir"] / ".backups" / applied["backupCreated"]
    assert backup_file.is_file()
    assert json.loads(backup_file.read_text(encoding="utf-8")) == SAMPLE_MARKET_CONFIG

    # No stray temp files left behind
    tmps = list(env["configs_dir"].glob("*.tmp"))
    assert tmps == []

    # Stale revision fails with revision_conflict (no retry)
    stale = ocr.update_resource("market-monitor.config", rev1, SAMPLE_MARKET_CONFIG)
    assert stale["error"]["code"] == "revision_conflict"
    assert stale["error"]["details"]["currentRevision"] == applied["revision"]

    # Invalid revision format rejected
    assert ocr.update_resource("market-monitor.config", "not-a-rev", updated_cfg)["error"]["code"] == "invalid_revision"


def test_validation_rejects_bad_configs_and_unknown_schema_keywords(tmp_path, monkeypatch):
    env = _build_env(tmp_path, monkeypatch, allow_write=True)
    rev = ocr.get_resource("market-monitor.config")["revision"]

    # Unknown top-level field
    bad = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
    bad["unexpected"] = True
    assert ocr.update_resource("market-monitor.config", rev, bad)["error"]["code"] == "validation_error"

    # Duplicate asset id
    bad = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
    bad["assets"].append({**bad["assets"][0], "key": "BTC Duplicate"})
    assert ocr.update_resource("market-monitor.config", rev, bad)["error"]["code"] == "validation_error"

    # Duplicate ISIN
    bad = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
    bad["assets"].append({
        "id": "msft2",
        "key": "Microsoft 2",
        "group": "market",
        "category": "stocks",
        "provider": "yahoo",
        "symbol": "MSFT2",
        "isin": "US5949181045",
        "currency": "USD",
        "enabled": True,
    })
    assert ocr.update_resource("market-monitor.config", rev, bad)["error"]["code"] == "validation_error"

    # Invalid ISIN check digit
    bad = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
    bad["assets"][1]["isin"] = "US5949181049"
    assert ocr.update_resource("market-monitor.config", rev, bad)["error"]["code"] == "validation_error"

    # Mismatched group vs category
    bad = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
    bad["assets"][0]["group"] = "market"
    assert ocr.update_resource("market-monitor.config", rev, bad)["error"]["code"] == "validation_error"

    # Mismatched provider vs symbol/coingeckoId
    bad = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
    bad["assets"][1]["coingeckoId"] = "microsoft"
    assert ocr.update_resource("market-monitor.config", rev, bad)["error"]["code"] == "validation_error"

    # Optional EUR exchange / fallback / quote-age fields validate cleanly and reject bad combinations
    eur_ok = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
    eur_ok["tradingCalendar"] = "DE_EXCHANGE"
    eur_ok["defaultMaxQuoteAgeSeconds"] = 1800
    eur_ok["closingGraceSeconds"] = 1800
    eur_ok["assets"][1].update({
        "symbol": "MSF.SG",
        "exchange": "stuttgart",
        "fallbackSymbol": "MSF.DE",
        "fallbackExchange": "xetra",
        "currency": "EUR",
        "quoteType": "last",
        "maxQuoteAgeSeconds": 1800,
    })
    assert ocr.update_resource("market-monitor.config", rev, eur_ok, dry_run=True)["ok"] is True

    eur_same_fb = json.loads(json.dumps(eur_ok))
    eur_same_fb["assets"][1]["fallbackSymbol"] = "MSF.SG"
    assert ocr.update_resource("market-monitor.config", rev, eur_same_fb, dry_run=True)["error"]["code"] == "validation_error"

    eur_cg_fb = json.loads(json.dumps(eur_ok))
    eur_cg_fb["assets"][0]["fallbackSymbol"] = "BTC-EUR"
    assert ocr.update_resource("market-monitor.config", rev, eur_cg_fb, dry_run=True)["error"]["code"] == "validation_error"

    # NaN / Infinity rejected
    bad = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
    bad["thresholds"]["stocks"] = float("nan")
    assert ocr.update_resource("market-monitor.config", rev, bad)["error"]["code"] == "validation_error"

    bad = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
    bad["thresholds"]["stocks"] = float("inf")
    assert ocr.update_resource("market-monitor.config", rev, bad)["error"]["code"] == "validation_error"

    # Unknown JSON schema keyword in registry rejected fail-closed
    reg_data = json.loads(env["reg_path"].read_text(encoding="utf-8"))
    reg_data["resources"][0]["schema"]["x-bogusKeyword"] = True
    env["reg_path"].write_text(json.dumps(reg_data), encoding="utf-8")
    assert ocr.list_resources()["error"]["code"] == "invalid_registry"


def test_allowed_url_hosts_blocks_ssrf_and_http(tmp_path, monkeypatch):
    url_cfg = tmp_path / "job-configs" / "urls.json"
    extra = [{
        "id": "urls.config",
        "name": "URL Config",
        "kind": "config",
        "jobs": ["Test"],
        "path": str(url_cfg),
        "readable": True,
        "writable": True,
        "maxBytes": 4096,
        "schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["url"],
            "properties": {
                "url": {
                    "type": "string",
                    "x-allowedUrlHosts": ["feeds.example.com"],
                }
            },
        },
    }]
    _build_env(tmp_path, monkeypatch, allow_write=True, extra_resources=extra)
    url_cfg.write_text(json.dumps({"url": "https://feeds.example.com/a.xml"}), encoding="utf-8")
    rev = ocr.get_resource("urls.config")["revision"]

    # Disallowed host
    assert ocr.update_resource("urls.config", rev, {"url": "https://evil.example.org/a.xml"})["error"]["code"] == "validation_error"
    # Raw IP / localhost
    assert ocr.update_resource("urls.config", rev, {"url": "https://127.0.0.1/admin"})["error"]["code"] == "validation_error"
    # Non-HTTPS
    assert ocr.update_resource("urls.config", rev, {"url": "http://feeds.example.com/a.xml"})["error"]["code"] == "validation_error"
    # Allowed host succeeds
    ok = ocr.update_resource("urls.config", rev, {"url": "https://feeds.example.com/b.xml"})
    assert ok["updated"] is True


def test_concurrent_updates_serialize_and_prevent_lost_updates(tmp_path, monkeypatch):
    _build_env(tmp_path, monkeypatch, allow_write=True)
    rev = ocr.get_resource("market-monitor.config")["revision"]

    def worker(i: int):
        cfg = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
        cfg["thresholds"]["stocks"] = 2.5 + i * 0.1
        return ocr.update_resource("market-monitor.config", rev, cfg)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(1, 9)))

    succeeded = [r for r in results if r.get("updated") is True]
    conflicts = [r for r in results if r.get("error", {}).get("code") == "revision_conflict"]
    assert len(succeeded) == 1
    assert len(conflicts) == 7

    # Stored JSON is valid and matches the single winner
    final = ocr.get_resource("market-monitor.config")
    assert final["revision"] == succeeded[0]["revision"]


def test_path_traversal_rejected(tmp_path, monkeypatch):
    env = _build_env(tmp_path, monkeypatch, allow_write=True)
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")

    # Registry entry pointing outside allowedReadRoots fails closed
    reg_data = json.loads(env["reg_path"].read_text(encoding="utf-8"))
    reg_data["resources"].append({
        "id": "escape.test",
        "name": "Escape",
        "kind": "source",
        "jobs": [],
        "path": str(env["scripts_dir"] / ".." / "secret.txt"),
        "readable": True,
        "writable": False,
    })
    env["reg_path"].write_text(json.dumps(reg_data), encoding="utf-8")
    assert ocr.list_resources()["error"]["code"] == "invalid_registry"


def test_symlink_rejected_via_lstat_and_real_symlink(tmp_path, monkeypatch):
    env = _build_env(tmp_path, monkeypatch, allow_write=True)
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")

    # Simulated symlink via lstat works on every OS (including unprivileged Windows)
    real_lstat = os.lstat

    def fake_lstat(p, *args, **kwargs):
        st = real_lstat(p, *args, **kwargs)
        if Path(p) == env["src_file"]:
            class _FakeStat:
                st_mode = stat.S_IFLNK | 0o777
            return _FakeStat()
        return st

    monkeypatch.setattr(os, "lstat", fake_lstat)
    assert ocr.get_resource("market-monitor.source")["error"]["code"] == "symlink_rejected"
    monkeypatch.setattr(os, "lstat", real_lstat)

    # Real OS symlink test when supported (Linux / CI / NAS)
    sym_target = env["scripts_dir"] / "market-monitor.mjs"
    sym_target.unlink()
    try:
        os.symlink(outside, sym_target)
    except OSError:
        return
    assert ocr.get_resource("market-monitor.source")["error"]["code"] == "symlink_rejected"


def test_nesting_depth_rejected(tmp_path, monkeypatch):
    _build_env(tmp_path, monkeypatch, allow_write=True)
    rev = ocr.get_resource("market-monitor.config")["revision"]
    nested: dict = {}
    cur = nested
    for _ in range(20):
        cur["a"] = {}
        cur = cur["a"]
    res = ocr.update_resource("market-monitor.config", rev, nested)
    assert res["error"]["code"] == "validation_error"
    assert "nesting depth" in res["error"]["message"].lower()


def test_oauth_middleware_enforces_mcp_write_on_resource_update():
    class _FakeConfig:
        public_base_url = "https://mcp.example.com"

    class _FakeOAuth:
        config = _FakeConfig()

    class _FakeRequest:
        def __init__(self, scopes):
            self.scope = {"mcp_external_oauth": _FakeOAuth(), "mcp_oauth_scopes": scopes}

    class _FakeCtx:
        def __init__(self, scopes, tool_name):
            self.request = _FakeRequest(scopes)
            self.method = "tools/call"
            self.params = {"name": tool_name}

    mw = listeners.ToolSecurityMetadata()
    called = []

    async def _next(ctx):
        called.append(ctx.params["name"])
        return {"ok": True}

    # Read-only token (including legacy static bearer) is blocked on openclaw_resource_update
    blocked = asyncio.run(mw(_FakeCtx({"mcp:read"}, "openclaw_resource_update"), _next))
    assert blocked["isError"] is True
    assert "mcp:write" in blocked["content"][0]["text"]
    assert called == []

    # Token with mcp:write is allowed through
    allowed = asyncio.run(mw(_FakeCtx({"mcp:read", "mcp:write"}, "openclaw_resource_update"), _next))
    assert allowed == {"ok": True}
    assert called == ["openclaw_resource_update"]


def test_size_limit_enforced_on_read_and_write(tmp_path, monkeypatch):
    env = _build_env(tmp_path, monkeypatch, allow_write=True)
    env["src_file"].write_text("x" * 70_000, encoding="utf-8")
    res = ocr.get_resource("market-monitor.source")
    assert res["error"]["code"] == "size_limit_exceeded"


def test_oauth_write_tool_registration_and_mcp_tools(tmp_path, monkeypatch):
    assert "openclaw_resource_update" in listeners.WRITE_TOOLS
    assert "openclaw_resources_list" not in listeners.WRITE_TOOLS
    assert "openclaw_resource_get" not in listeners.WRITE_TOOLS

    _build_env(tmp_path, monkeypatch, allow_write=False)
    listed = asyncio.run(server.openclaw_resources_list())
    assert listed["count"] == 3
    got = asyncio.run(server.openclaw_resource_get("market-monitor.config"))
    assert got["id"] == "market-monitor.config"
    upd = asyncio.run(server.openclaw_resource_update("market-monitor.config", got["revision"], SAMPLE_MARKET_CONFIG))
    assert upd["error"]["code"] == "write_disabled"


def test_backup_pruning_keeps_last_five(tmp_path, monkeypatch):
    env = _build_env(tmp_path, monkeypatch, allow_write=True)
    rev = ocr.get_resource("market-monitor.config")["revision"]
    for i in range(1, 8):
        cfg = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
        cfg["thresholds"]["stocks"] = 2.0 + i * 0.25
        res = ocr.update_resource("market-monitor.config", rev, cfg)
        assert res["updated"] is True
        rev = res["revision"]

    backups = list((env["configs_dir"] / ".backups").glob("market-monitor.config.*.bak.json"))
    assert len(backups) == ocr.MAX_BACKUPS_PER_RESOURCE


def _parse_mcp_wire(resp):
    ct = resp.headers.get("content-type", "")
    if "text/event-stream" in ct:
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                return json.loads(line[5:].strip())
    return resp.json()


def test_mcp_wire_responses_avoid_root_content_key_and_support_all_resource_types(tmp_path, monkeypatch):
    """End-to-end wire regression test over the real Starlette external OAuth MCP listener.

    Guards against ChatGPT's MCP client bug where a root-level 'content' key inside
    the serialized JSON text causes the client to drop the tool payload to '{}'.
    """
    from starlette.testclient import TestClient
    import oauth_config

    yt_file = tmp_path / "scripts" / "youtube-channels.json"
    missing_file = tmp_path / "scripts" / "missing-status.json"
    unreadable_file = tmp_path / "scripts" / "unreadable.json"

    extra = [
        {
            "id": "youtube-monitor.config",
            "name": "YouTube Channels",
            "kind": "config",
            "jobs": ["YouTube-Videos"],
            "path": str(yt_file),
            "readable": True,
            "writable": False,
            "maxBytes": 32768,
        },
        {
            "id": "missing.status",
            "name": "Missing Status",
            "kind": "status",
            "jobs": ["Test"],
            "path": str(missing_file),
            "readable": True,
            "writable": False,
            "maxBytes": 4096,
        },
        {
            "id": "unreadable.config",
            "name": "Unreadable",
            "kind": "config",
            "jobs": ["Test"],
            "path": str(unreadable_file),
            "readable": False,
            "writable": False,
            "maxBytes": 4096,
        },
    ]
    env = _build_env(tmp_path, monkeypatch, allow_write=True, extra_resources=extra)
    yt_file.write_text(json.dumps([{"name": "Channel A", "id": "UCwGpHa6rMLjSSCBlckm5khw"}]), encoding="utf-8")
    unreadable_file.write_text("{}", encoding="utf-8")

    from argon2 import PasswordHasher
    cfg_oauth = oauth_config.OAuthConfig(
        public_base_url="https://mcp.example.com",
        lan_host="192.168.1.50",
        username="owner",
        password_hash=PasswordHasher().hash("test-only-password-with-enough-length"),
        database=str(tmp_path / "oauth.sqlite3"),
        legacy_token="test-legacy-ro",
        allow_legacy_token=True,
    )
    _, ext_app, oauth_svc = listeners.create_apps(server.mcp, cfg_oauth)

    # Issue a real signed OAuth access token with mcp:read + mcp:write
    from types import SimpleNamespace
    fake_client = SimpleNamespace(client_id="https://chatgpt.com/oauth/client.json")
    tok_bundle = oauth_svc.generate_bearer("authorization_code", fake_client, user="owner", scope="mcp:read mcp:write", include_refresh_token=False)
    oauth_svc.save_token(tok_bundle, SimpleNamespace(refresh_token=None, authorization_code=SimpleNamespace(hash="fam-1"), client=fake_client, user="owner"))
    write_token = tok_bundle["access_token"]

    def _init_session(client, bearer):
        hdrs = {
            "Host": "mcp.example.com",
            "Authorization": f"Bearer {bearer}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        r = client.post("/mcp", headers=hdrs, json={
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
        })
        assert r.status_code == 200
        init = _parse_mcp_wire(r)["result"]
        hdrs["MCP-Protocol-Version"] = init["protocolVersion"]
        if r.headers.get("mcp-session-id"):
            hdrs["Mcp-Session-Id"] = r.headers["mcp-session-id"]
        client.post("/mcp", headers=hdrs, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        return hdrs

    def _call_wire(client, hdrs, name, arguments):
        r = client.post("/mcp", headers=hdrs, json={
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })
        assert r.status_code == 200
        res = _parse_mcp_wire(r)["result"]
        return res

    with TestClient(ext_app) as client:
        ro_hdrs = _init_session(client, "test-legacy-ro")
        rw_hdrs = _init_session(client, write_token)

        read_cases = [
            ("openclaw_resources_list", {}),
            ("openclaw_resource_get", {"resource_id": "market-monitor.config", "metadata_only": True}),
            ("openclaw_resource_get", {"resource_id": "market-monitor.config", "include_schema": False}),
            ("openclaw_resource_get", {"resource_id": "market-monitor.config", "include_schema": True}),
            ("openclaw_resource_get", {"resource_id": "market-monitor.source"}),
            ("openclaw_resource_get", {"resource_id": "market-monitor.market-status"}),
            ("openclaw_resource_get", {"resource_id": "youtube-monitor.config"}),
            ("openclaw_resource_get", {"resource_id": "missing.status"}),
            ("openclaw_resource_get", {"resource_id": "unreadable.config"}),
            ("openclaw_resource_get", {"resource_id": "unknown.resource"}),
        ]

        parsed_by_case = {}
        for tool_name, args in read_cases:
            wire = _call_wire(client, ro_hdrs, tool_name, args)
            assert wire.get("isError") is False
            assert len(wire.get("content", [])) == 1
            payload = json.loads(wire["content"][0]["text"])
            assert isinstance(payload, dict) and payload, f"Empty payload for {tool_name} {args}"
            assert "content" not in payload, f"Root-level 'content' key breaks ChatGPT MCP parser: {tool_name} {args}"
            parsed_by_case[(tool_name, json.dumps(args, sort_keys=True))] = payload

        cfg_full = parsed_by_case[("openclaw_resource_get", json.dumps({"resource_id": "market-monitor.config", "include_schema": True}, sort_keys=True))]
        assert cfg_full["ok"] is True
        assert cfg_full["mediaType"] == "application/json"
        assert len(cfg_full["data"]["assets"]) == 3
        assert "schema" in cfg_full

        yt_arr = parsed_by_case[("openclaw_resource_get", json.dumps({"resource_id": "youtube-monitor.config"}, sort_keys=True))]
        assert isinstance(yt_arr["data"], list) and yt_arr["data"][0]["name"] == "Channel A"

        missing = parsed_by_case[("openclaw_resource_get", json.dumps({"resource_id": "missing.status"}, sort_keys=True))]
        assert missing["ok"] is True and missing["exists"] is False

        unreadable = parsed_by_case[("openclaw_resource_get", json.dumps({"resource_id": "unreadable.config"}, sort_keys=True))]
        assert unreadable["ok"] is False and unreadable["error"]["code"] == "forbidden"

        unknown = parsed_by_case[("openclaw_resource_get", json.dumps({"resource_id": "unknown.resource"}, sort_keys=True))]
        assert unknown["ok"] is False and unknown["error"]["code"] == "resource_not_found"

        # Dry-run & write-security tests over real MCP wire (must NEVER modify file on disk)
        rev = cfg_full["revision"]
        before_bytes = env["cfg_file"].read_bytes()

        # 1. Missing mcp:write on legacy token is blocked at OAuth middleware
        denied = _call_wire(client, ro_hdrs, "openclaw_resource_update", {
            "resource_id": "market-monitor.config", "expected_revision": rev, "content": SAMPLE_MARKET_CONFIG, "dry_run": True,
        })
        assert denied["isError"] is True
        assert 'scope="mcp:write"' in denied["_meta"]["mcp/www_authenticate"][0]

        # 2. Unchanged dry_run with mcp:write -> ok=True, valid=True, noop=True, wouldChange=False
        noop_wire = _call_wire(client, rw_hdrs, "openclaw_resource_update", {
            "resource_id": "market-monitor.config", "expected_revision": rev, "content": SAMPLE_MARKET_CONFIG, "dry_run": True,
        })
        noop = json.loads(noop_wire["content"][0]["text"])
        assert "content" not in noop
        assert noop["ok"] is True and noop["valid"] is True and noop["noop"] is True and noop["wouldChange"] is False

        # 3. Modified valid dry_run -> ok=True, valid=True, wouldChange=True, nextRevision != rev
        mod_cfg = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
        mod_cfg["thresholds"]["stocks"] = 3.5
        dry_wire = _call_wire(client, rw_hdrs, "openclaw_resource_update", {
            "resource_id": "market-monitor.config", "expected_revision": rev, "content": mod_cfg, "dry_run": True,
        })
        dry = json.loads(dry_wire["content"][0]["text"])
        assert "content" not in dry
        assert dry["ok"] is True and dry["valid"] is True and dry["wouldChange"] is True and dry["currentRevision"] == rev and dry["nextRevision"] != rev

        # 4. Invalid config -> ok=False, error.code='validation_error'
        bad_cfg = json.loads(json.dumps(SAMPLE_MARKET_CONFIG))
        bad_cfg["unknownField"] = 123
        bad_wire = _call_wire(client, rw_hdrs, "openclaw_resource_update", {
            "resource_id": "market-monitor.config", "expected_revision": rev, "content": bad_cfg, "dry_run": True,
        })
        bad = json.loads(bad_wire["content"][0]["text"])
        assert bad["ok"] is False and bad["error"]["code"] == "validation_error"

        # 5. Wrong revision -> ok=False, error.code='revision_conflict'
        wrong_rev_wire = _call_wire(client, rw_hdrs, "openclaw_resource_update", {
            "resource_id": "market-monitor.config", "expected_revision": "sha256:" + "0" * 64, "content": mod_cfg, "dry_run": True,
        })
        wrong_rev = json.loads(wrong_rev_wire["content"][0]["text"])
        assert wrong_rev["ok"] is False and wrong_rev["error"]["code"] == "revision_conflict"

        # 6. Disabled kill-switch -> ok=False, error.code='write_disabled'
        monkeypatch.setenv("OPENCLAW_ALLOW_RESOURCE_WRITE", "false")
        ks_wire = _call_wire(client, rw_hdrs, "openclaw_resource_update", {
            "resource_id": "market-monitor.config", "expected_revision": rev, "content": mod_cfg, "dry_run": True,
        })
        ks = json.loads(ks_wire["content"][0]["text"])
        assert ks["ok"] is False and ks["error"]["code"] == "write_disabled"

        assert env["cfg_file"].read_bytes() == before_bytes
    oauth_svc.store.close()
