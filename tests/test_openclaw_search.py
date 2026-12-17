"""OpenClaw search-client endpoint: dedicated bearer token and tool isolation."""
import json
from dataclasses import replace
import os
import stat

import pytest
from argon2 import PasswordHasher
from starlette.testclient import TestClient

from listeners import OPENCLAW_SEARCH_PATH, create_apps
import oauth_config
from oauth_config import OAuthConfig, resolve_openclaw_search_token
from server import mcp

BASE = "https://mcp.example.com"
PASSWORD = "test-only-password-with-enough-length"
SEARCH_TOKEN = "search-client-token-" + "x" * 32
LEGACY_TOKEN = "test-only-legacy-token"


@pytest.fixture(scope="module")
def password_hash():
    return PasswordHasher().hash(PASSWORD)


def make_config(tmp_path, password_hash, **overrides):
    values = dict(
        public_base_url=BASE,
        username="owner",
        password_hash=password_hash,
        database=str(tmp_path / "oauth.sqlite3"),
        legacy_token=LEGACY_TOKEN,
        openclaw_search_token=SEARCH_TOKEN,
    )
    values.update(overrides)
    return OAuthConfig(**values)


def rpc_response(response):
    assert response.status_code == 200, response.text
    if response.headers["content-type"].startswith("application/json"):
        return response.json()
    return json.loads(
        next(line[6:] for line in response.text.splitlines() if line.startswith("data: "))
    )


def initialize(client, token=None, path=OPENCLAW_SEARCH_PATH):
    headers = {
        "Accept": "application/json, text/event-stream",
        "Host": "192.168.1.50:8000",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    return client.post(
        path,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "openclaw-search-tests", "version": "1"},
            },
        },
        headers=headers,
    )


def session_headers(initialized, token=None):
    headers = {
        "Accept": "application/json, text/event-stream",
        "Host": "192.168.1.50:8000",
        "MCP-Protocol-Version": "2025-11-25",
        "Mcp-Session-Id": initialized.headers["mcp-session-id"],
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    return headers


def tools_list(client, token=None, path=OPENCLAW_SEARCH_PATH):
    initialized = initialize(client, token, path)
    assert "result" in rpc_response(initialized)
    headers = session_headers(initialized, token)
    assert client.post(
        path,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        headers=headers,
    ).status_code == 202
    result = rpc_response(
        client.post(path, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers)
    )
    return result["result"]["tools"], headers


def tool_call(client, headers, name, arguments, path=OPENCLAW_SEARCH_PATH):
    return rpc_response(
        client.post(
            path,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            headers=headers,
        )
    )


def test_search_endpoint_requires_dedicated_token_and_limits_tools(tmp_path, password_hash):
    config = make_config(tmp_path, password_hash)
    lan, _, oauth = create_apps(mcp, config)
    try:
        with TestClient(lan, base_url="http://192.168.1.50:8000") as client:
            assert initialize(client).status_code == 401
            assert initialize(client, "wrong-token").status_code == 401
            assert initialize(client, LEGACY_TOKEN).status_code == 401

            tools, headers = tools_list(client, SEARCH_TOKEN)
            assert {tool["name"] for tool in tools} == {"web_search", "web_fetch"}

            denied = tool_call(client, headers, "current_time", {})
            assert denied["result"]["isError"] is True
            assert "restricted" in denied["result"]["content"][0]["text"]
    finally:
        oauth.store.close()


def test_existing_lan_endpoint_remains_unauthenticated(tmp_path, password_hash):
    config = make_config(tmp_path, password_hash)
    lan, _, oauth = create_apps(mcp, config)
    try:
        with TestClient(lan, base_url="http://192.168.1.50:8000") as client:
            tools, _ = tools_list(client, path="/mcp")
            assert "web_search" in {tool["name"] for tool in tools}
            assert len(tools) > 2
    finally:
        oauth.store.close()


def test_search_endpoint_disabled_without_token(tmp_path, password_hash):
    config = replace(make_config(tmp_path, password_hash), openclaw_search_token="")
    lan, _, oauth = create_apps(mcp, config)
    try:
        with TestClient(lan, base_url="http://192.168.1.50:8000") as client:
            response = initialize(client, SEARCH_TOKEN)
            assert response.status_code == 404
    finally:
        oauth.store.close()


def test_search_endpoint_forwards_structured_web_search(tmp_path, password_hash, monkeypatch):
    import server

    class FakeRouter:
        async def search(self, request):
            return {
                "provider": "exa_direct",
                "results": [{"title": "T", "url": "https://example.org/a", "text": "S"}],
                "fallbacks": [],
                "raw_text": "opaque",
            }

    monkeypatch.setattr(server, "_exa_router", lambda: FakeRouter())
    config = make_config(tmp_path, password_hash)
    lan, _, oauth = create_apps(mcp, config)
    try:
        with TestClient(lan, base_url="http://192.168.1.50:8000") as client:
            tools, headers = tools_list(client, SEARCH_TOKEN)
            assert {tool["name"] for tool in tools} == {"web_search", "web_fetch"}
            result = tool_call(
                client,
                headers,
                "web_search",
                {"query": "query", "num_results": 2, "structured": True},
            )
            assert result["result"].get("isError") is not True
            payload = json.loads(result["result"]["content"][0]["text"])
            assert payload["results"][0]["url"] == "https://example.org/a"
            assert "raw_text" not in payload
    finally:
        oauth.store.close()


def test_search_token_validation(password_hash):
    with pytest.raises(ValueError, match="32-4096"):
        OAuthConfig(BASE, "owner", password_hash, openclaw_search_token="too-short")
    with pytest.raises(ValueError, match="must differ"):
        OAuthConfig(
            BASE,
            "owner",
            password_hash,
            legacy_token="a" * 40,
            openclaw_search_token="a" * 40,
        )


def test_auto_provisioned_token_file_is_created_once_and_reused(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENCLAW_SEARCH_CLIENT_TOKEN", raising=False)
    monkeypatch.delenv("OPENCLAW_SEARCH_CLIENT_TOKEN_FILE", raising=False)
    token_path = tmp_path / ".openclaw-search-token"
    monkeypatch.setenv("OPENCLAW_SEARCH_TOKEN_PATH", str(token_path))
    first = resolve_openclaw_search_token()
    assert len(first) >= 32
    assert token_path.is_file()
    if os.name == "posix":
        # OpenClaw reads this file as a different UID; 0600 would break it.
        assert stat.S_IMODE(token_path.stat().st_mode) == 0o644
    assert token_path.read_text(encoding="utf-8").strip() == first
    assert resolve_openclaw_search_token() == first

    token_path.write_text("short\n", encoding="utf-8")
    with pytest.raises(ValueError, match="valid search token"):
        resolve_openclaw_search_token()

    token_path.unlink()
    token_path.mkdir()
    with pytest.raises(ValueError, match="regular"):
        resolve_openclaw_search_token()


def test_default_token_file_is_regenerated_when_invalid(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENCLAW_SEARCH_CLIENT_TOKEN", raising=False)
    monkeypatch.delenv("OPENCLAW_SEARCH_CLIENT_TOKEN_FILE", raising=False)
    monkeypatch.delenv("OPENCLAW_SEARCH_TOKEN_PATH", raising=False)
    token_path = tmp_path / ".openclaw-search-token"
    token_path.write_text("truncated", encoding="utf-8")
    monkeypatch.setattr(oauth_config, "OPENCLAW_SEARCH_TOKEN_PATH", str(token_path))
    token = resolve_openclaw_search_token()
    assert len(token) >= 32
    assert token_path.read_text(encoding="utf-8").strip() == token
    assert resolve_openclaw_search_token() == token


def test_explicit_search_token_wins_over_auto_provisioning(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENCLAW_SEARCH_CLIENT_TOKEN", "explicit-" + "z" * 40)
    token_path = tmp_path / ".openclaw-search-token"
    monkeypatch.setenv("OPENCLAW_SEARCH_TOKEN_PATH", str(token_path))
    assert resolve_openclaw_search_token() == "explicit-" + "z" * 40
    assert not token_path.exists()


def test_explicit_token_file_is_supported_for_docker_secret_migration(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENCLAW_SEARCH_CLIENT_TOKEN", raising=False)
    token_file = tmp_path / "openclaw_search_token"
    token_file.write_text("file-secret-" + "q" * 40 + "\n", encoding="utf-8")
    monkeypatch.setenv("OPENCLAW_SEARCH_CLIENT_TOKEN_FILE", str(token_file))
    assert resolve_openclaw_search_token() == "file-secret-" + "q" * 40


@pytest.mark.parametrize("name", [
    "MCP_AUTH_TOKEN", "OPENCLAW_GATEWAY_TOKEN", "EXA_API_KEY",
    "MCP_REMOTE_TOKEN", "WORKER_MCP_TOKEN",
])
def test_search_token_must_not_reuse_existing_credentials(name, monkeypatch):
    token = "shared-" + "s" * 40
    monkeypatch.setenv(name, token)
    with pytest.raises(ValueError, match=name):
        oauth_config.validate_search_token_isolation(token)
