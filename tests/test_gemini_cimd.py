"""Offline tests for exact, configuration-based Google Gemini CIMD OAuth support."""
import base64
from contextlib import ExitStack
import hashlib
import json
import re
import time
from urllib.parse import parse_qs, urlsplit

from argon2 import PasswordHasher
import httpx
import jwt
import pytest
from starlette.testclient import TestClient

from listeners import ADMIN_TOOLS, WRITE_TOOLS, create_apps
from oauth_config import OAuthConfig, validate_gemini_cimd
from server import mcp

BASE = "https://mcp.example.com"
PASSWORD = "test-only-password-with-enough-length"
VERIFIER = "g" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")

# Synthetic test-only provider ID (never a real deployment identifier).
TEST_PROVIDER_ID = "user_bound_custom-mcp-00000000000000000000test"
GEMINI_CLIENT_ID = f"https://accountlinking.google.com/clientidmetadata/user_bound_provider/{TEST_PROVIDER_ID}"
GEMINI_REDIRECT = f"https://oauth-redirect.googleusercontent.com/r/{TEST_PROVIDER_ID}"
GEMINI_SANDBOX_REDIRECT = f"https://oauth-redirect-sandbox.googleusercontent.com/r/{TEST_PROVIDER_ID}"
GEMINI_TEST_REDIRECT = f"https://oauth-redirect-test.googleusercontent.com/r/{TEST_PROVIDER_ID}"
GEMINI_ALT_PATH_REDIRECT = f"https://oauth-redirect.googleusercontent.com/a/{TEST_PROVIDER_ID}"
OTHER_GEMINI_CLIENT_ID = "https://accountlinking.google.com/clientidmetadata/user_bound_provider/user_bound_custom-mcp-99999999999999999999other"

GEMINI_META = {
    "client_id": GEMINI_CLIENT_ID,
    "client_name": "Google",
    "redirect_uris": [
        GEMINI_SANDBOX_REDIRECT,
        GEMINI_TEST_REDIRECT,
        GEMINI_REDIRECT,
        f"https://oauth-redirect-sandbox.googleusercontent.com/a/{TEST_PROVIDER_ID}",
        f"https://oauth-redirect-test.googleusercontent.com/a/{TEST_PROVIDER_ID}",
        GEMINI_ALT_PATH_REDIRECT,
    ],
    "token_endpoint_auth_method": "none",
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "scope": "mcp:read offline_access",
}

CHATGPT_ID = "https://chatgpt.com/oauth/client.json"
CHATGPT_REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
CHATGPT_META = {
    "client_id": CHATGPT_ID,
    "redirect_uris": [CHATGPT_REDIRECT],
    "grant_types": ["authorization_code", "refresh_token"],
    "token_endpoint_auth_methods_supported": ["none"],
}
CLAUDE_ID = "https://claude.ai/oauth/mcp-oauth-client-metadata"
CLAUDE_REDIRECT = "https://claude.ai/api/mcp/auth_callback"
CLAUDE_META = {
    "client_id": CLAUDE_ID,
    "client_name": "Claude",
    "client_uri": "https://claude.ai",
    "redirect_uris": [CLAUDE_REDIRECT],
    "response_types": ["code"],
    "grant_types": ["authorization_code", "refresh_token"],
    "token_endpoint_auth_method": "none",
}


def mock_cimd(monkeypatch, handler):
    real_client = httpx.Client
    monkeypatch.setattr(
        "oauth_server.httpx.Client",
        lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs),
    )


@pytest.fixture(scope="session")
def password_hash():
    return PasswordHasher().hash(PASSWORD)


@pytest.fixture
def gemini_cimd(monkeypatch):
    requested = []

    def response(request):
        requested.append(str(request.url))
        assert str(request.url) == GEMINI_CLIENT_ID
        assert request.headers["accept"] == "application/json"
        return httpx.Response(200, json=GEMINI_META, headers={"Content-Type": "application/json; charset=utf-8"})

    mock_cimd(monkeypatch, response)
    return requested


@pytest.fixture
def gemini_apps(tmp_path, password_hash, gemini_cimd):
    cfg = OAuthConfig(
        BASE,
        "owner",
        password_hash,
        database=str(tmp_path / "oauth.sqlite3"),
        legacy_token="test-only-legacy-token",
        gemini_client_id=GEMINI_CLIENT_ID,
        gemini_redirect_uri=GEMINI_REDIRECT,
    )
    lan, external, oauth = create_apps(mcp, cfg)
    oauth.store.cache_client(CHATGPT_ID, CHATGPT_META)
    oauth.store.cache_client(CLAUDE_ID, CLAUDE_META)
    with ExitStack() as stack:
        lan_client = stack.enter_context(TestClient(lan, base_url="http://192.168.1.50:8000"))
        public_client = stack.enter_context(TestClient(external, base_url=BASE))
        yield lan_client, public_client, oauth, gemini_cimd
    oauth.store.close()


def auth_params(client_id=GEMINI_CLIENT_ID, redirect_uri=GEMINI_REDIRECT, **changes):
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "state": "gemini-test-state",
        "scope": "mcp:read offline_access",
        "resource": BASE + "/mcp",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
    }
    params.update(changes)
    return params


def authorize_code(public, client_id=GEMINI_CLIENT_ID, redirect_uri=GEMINI_REDIRECT, **changes):
    params = auth_params(client_id=client_id, redirect_uri=redirect_uri, **changes)
    response = public.get("/oauth/authorize", params=params, follow_redirects=False)
    assert response.status_code == 200, response.text
    assert f"form-action 'self' https://{urlsplit(redirect_uri).hostname};" in response.headers["content-security-policy"]
    fields = dict(re.findall(r'name="(request_id|csrf)" value="([^"]+)"', response.text))
    fields.update(username="owner", password=PASSWORD, decision="allow")
    if "offline_access" in params.get("scope", "").split():
        fields["offline_access"] = "1"
    response = public.post("/oauth/authorize", data=fields, headers={"Origin": BASE}, follow_redirects=False)
    assert response.status_code == 302, response.text
    callback = urlsplit(response.headers["location"])
    assert callback._replace(query="").geturl() == redirect_uri
    query = parse_qs(callback.query)
    assert query["state"] == [params["state"]]
    assert query["iss"] == [BASE]
    return query["code"][0]


def rpc_response(response):
    assert response.status_code == 200, response.text
    if response.headers["content-type"].startswith("application/json"):
        return response.json()
    return json.loads(next(line[6:] for line in response.text.splitlines() if line.startswith("data: ")))


def initialize(client, token):
    response = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "gemini-cimd-test", "version": "1"},
            },
        },
        headers={"Accept": "application/json, text/event-stream", "Authorization": "Bearer " + token},
    )
    assert response.status_code == 200, response.text
    headers = {
        "Accept": "application/json, text/event-stream",
        "Authorization": "Bearer " + token,
        "mcp-session-id": response.headers["mcp-session-id"],
        "mcp-protocol-version": "2025-11-25",
    }
    notify = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers)
    assert notify.status_code in (200, 202), notify.text
    return headers


# --- Config & exact allowlist validation ---

def test_gemini_cimd_config_disabled_when_unset(tmp_path, password_hash):
    cfg = OAuthConfig(BASE, "owner", password_hash, database=str(tmp_path / "oauth.sqlite3"))
    assert cfg.gemini_enabled is False


@pytest.mark.parametrize("client_id, redirect_uri", [
    (GEMINI_CLIENT_ID, ""),
    ("", GEMINI_REDIRECT),
    (GEMINI_CLIENT_ID, "https://oauth-redirect.googleusercontent.com/r/*"),
    (GEMINI_CLIENT_ID, GEMINI_SANDBOX_REDIRECT),
    (GEMINI_CLIENT_ID, GEMINI_ALT_PATH_REDIRECT),
    (GEMINI_CLIENT_ID, "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-99999999999999999999other"),
    ("https://evil.example/clientidmetadata/user_bound_provider/" + TEST_PROVIDER_ID, GEMINI_REDIRECT),
    (GEMINI_CLIENT_ID + "?x=1", GEMINI_REDIRECT),
    (GEMINI_CLIENT_ID, GEMINI_REDIRECT + "#frag"),
    ("http://accountlinking.google.com/clientidmetadata/user_bound_provider/" + TEST_PROVIDER_ID, GEMINI_REDIRECT),
])
def test_gemini_cimd_config_fails_closed(client_id, redirect_uri):
    with pytest.raises(ValueError):
        validate_gemini_cimd(client_id, redirect_uri)


# --- SSRF protection & CIMD metadata validation ---

def test_non_allowlisted_google_client_rejected_without_outbound_fetch(gemini_apps):
    _, public, _, requested = gemini_apps
    resp = public.get(
        "/oauth/authorize",
        params=auth_params(
            client_id=OTHER_GEMINI_CLIENT_ID,
            redirect_uri="https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-99999999999999999999other",
        ),
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_client"
    assert requested == []  # Never fetches an unconfigured client_id


@pytest.mark.parametrize("mutator", [
    lambda m: {**m, "client_id": OTHER_GEMINI_CLIENT_ID},
    lambda m: {**m, "token_endpoint_auth_method": "client_secret_basic"},
    lambda m: {**m, "client_name": ""},
    lambda m: {**m, "redirect_uris": [GEMINI_SANDBOX_REDIRECT]},  # missing configured prod redirect
    lambda m: {**m, "redirect_uris": [*m["redirect_uris"], "https://evil.example/cb"]},  # foreign redirect
    lambda m: {**m, "grant_types": ["client_credentials"]},
    lambda m: {**m, "response_types": ["token"]},
])
def test_gemini_cimd_rejects_malformed_or_untrusted_metadata(tmp_path, password_hash, monkeypatch, mutator):
    cfg = OAuthConfig(
        BASE,
        "owner",
        password_hash,
        database=str(tmp_path / "oauth.sqlite3"),
        gemini_client_id=GEMINI_CLIENT_ID,
        gemini_redirect_uri=GEMINI_REDIRECT,
    )
    _, _, oauth = create_apps(mcp, cfg)
    try:
        bad_meta = mutator(GEMINI_META)
        mock_cimd(monkeypatch, lambda req: httpx.Response(200, json=bad_meta))
        assert oauth.query_client(GEMINI_CLIENT_ID) is None
    finally:
        oauth.store.close()


def test_gemini_cimd_rejects_redirect_non_json_and_oversized_body(tmp_path, password_hash, monkeypatch):
    cfg = OAuthConfig(
        BASE,
        "owner",
        password_hash,
        database=str(tmp_path / "oauth.sqlite3"),
        gemini_client_id=GEMINI_CLIENT_ID,
        gemini_redirect_uri=GEMINI_REDIRECT,
    )
    _, _, oauth = create_apps(mcp, cfg)
    try:
        mock_cimd(monkeypatch, lambda req: httpx.Response(302, headers={"Location": "https://evil.example/meta.json"}))
        assert oauth.query_client(GEMINI_CLIENT_ID) is None

        mock_cimd(monkeypatch, lambda req: httpx.Response(200, text="{}", headers={"Content-Type": "text/plain"}))
        assert oauth.query_client(GEMINI_CLIENT_ID) is None

        mock_cimd(
            monkeypatch,
            lambda req: httpx.Response(200, content=b" " * 70000, headers={"Content-Type": "application/json"}),
        )
        assert oauth.query_client(GEMINI_CLIENT_ID) is None
    finally:
        oauth.store.close()


# --- Full flow, redirect pinning, PKCE, resource, refresh & revoke ---

def test_gemini_cimd_full_oauth_flow_refresh_and_revoke(gemini_apps):
    _, public, oauth, requested = gemini_apps
    # Server metadata stays unchanged: no DCR, no client_secret auth methods
    meta = public.get("/.well-known/oauth-authorization-server").json()
    assert "registration_endpoint" not in meta
    assert meta["token_endpoint_auth_methods_supported"] == ["none"]
    assert meta["client_id_metadata_document_supported"] is True

    long_state = "s" * 3000
    code = authorize_code(public, state=long_state)
    assert requested == [GEMINI_CLIENT_ID]  # Fetched once and cached

    tok_resp = public.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": GEMINI_CLIENT_ID,
            "code": code,
            "redirect_uri": GEMINI_REDIRECT,
            "code_verifier": VERIFIER,
            "resource": BASE + "/mcp",
        },
    )
    assert tok_resp.status_code == 200, tok_resp.text
    token_data = tok_resp.json()
    assert token_data["scope"] == "mcp:read offline_access"
    assert "refresh_token" in token_data

    claims = jwt.decode(
        token_data["access_token"],
        oauth.store.public_key,
        algorithms=["RS256"],
        audience=BASE + "/mcp",
        issuer=BASE,
    )
    assert claims["client_id"] == GEMINI_CLIENT_ID

    # Refresh token rotation works and replays revoke family
    ref = public.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": GEMINI_CLIENT_ID,
            "refresh_token": token_data["refresh_token"],
            "resource": BASE + "/mcp",
        },
    )
    assert ref.status_code == 200, ref.text
    rotated = ref.json()
    assert rotated["refresh_token"] != token_data["refresh_token"]

    # Revoke
    rev = public.post("/oauth/revoke", data={"client_id": GEMINI_CLIENT_ID, "token": rotated["refresh_token"]})
    assert rev.status_code == 200
    assert public.get("/mcp", headers={"Authorization": "Bearer " + rotated["access_token"]}).status_code == 401


@pytest.mark.parametrize("disallowed_redirect", [
    GEMINI_SANDBOX_REDIRECT,
    GEMINI_TEST_REDIRECT,
    GEMINI_ALT_PATH_REDIRECT,
    "https://evil.example/cb",
])
def test_gemini_cimd_pins_runtime_redirect_to_exact_configured_uri(gemini_apps, disallowed_redirect):
    _, public, _, _ = gemini_apps
    resp = public.get("/oauth/authorize", params=auth_params(redirect_uri=disallowed_redirect))
    assert resp.status_code == 400


def test_gemini_cimd_enforces_pkce_resource_and_read_only_scopes(gemini_apps):
    _, public, _, _ = gemini_apps

    # Missing PKCE -> rejected
    no_pkce = auth_params()
    no_pkce.pop("code_challenge")
    no_pkce.pop("code_challenge_method")
    r = public.get("/oauth/authorize", params=no_pkce, follow_redirects=False)
    assert r.status_code == 302
    assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["invalid_request"]

    # Plain PKCE -> rejected
    r = public.get("/oauth/authorize", params=auth_params(code_challenge_method="plain"), follow_redirects=False)
    assert r.status_code == 302
    assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["invalid_request"]

    # Wrong resource -> rejected
    r = public.get("/oauth/authorize", params=auth_params(resource="https://other.example/mcp"), follow_redirects=False)
    assert r.status_code == 302
    assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["invalid_request"]

    # Write or admin scopes -> invalid_scope
    for bad_scope in ("mcp:write", "mcp:read mcp:write", "mcp:read mcp:admin:read", "mcp:read mcp:admin:write"):
        r = public.get("/oauth/authorize", params=auth_params(scope=bad_scope), follow_redirects=False)
        assert r.status_code == 302, bad_scope
        assert parse_qs(urlsplit(r.headers["location"]).query)["error"] == ["invalid_scope"]


# --- Tool filtering, server-side write blocking & token isolation ---

def test_gemini_cimd_hides_write_tools_and_blocks_direct_calls(gemini_apps):
    _, public, _, _ = gemini_apps
    code = authorize_code(public)
    tok = public.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": GEMINI_CLIENT_ID,
            "code": code,
            "redirect_uri": GEMINI_REDIRECT,
            "code_verifier": VERIFIER,
            "resource": BASE + "/mcp",
        },
    ).json()
    headers = initialize(public, tok["access_token"])

    listed = rpc_response(
        public.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    )["result"]["tools"]
    names = {tool["name"] for tool in listed}
    assert "current_time" in names
    assert "web_search" in names
    assert not (names & WRITE_TOOLS)
    assert not (names & ADMIN_TOOLS)

    # Server-side enforcement on direct write tool calls
    for idx, tool_name in enumerate(sorted(WRITE_TOOLS), start=10):
        resp = public.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": tool_name, "arguments": {}}},
        )
        result = rpc_response(resp)["result"]
        assert result["isError"] is True, tool_name
        assert "scope is required" in result["content"][0]["text"], tool_name

    # OpenPortfolio stays isolated via ck_owner
    op_resp = public.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "openportfolio_overview", "arguments": {}}},
    )
    op_payload = json.loads(rpc_response(op_resp)["result"]["content"][0]["text"])
    assert op_payload["ok"] is False
    assert op_payload["error"]["code"] in ("NOT_CONFIGURED", "FORBIDDEN")


def test_token_isolation_and_chatgpt_claude_regression(gemini_apps):
    _, public, _, _ = gemini_apps

    # Gemini token cannot be refreshed or revoked by ChatGPT
    g_code = authorize_code(public)
    g_tok = public.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": GEMINI_CLIENT_ID,
            "code": g_code,
            "redirect_uri": GEMINI_REDIRECT,
            "code_verifier": VERIFIER,
            "resource": BASE + "/mcp",
        },
    ).json()
    assert public.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "client_id": CHATGPT_ID, "refresh_token": g_tok["refresh_token"], "resource": BASE + "/mcp"},
    ).status_code == 400
    public.post("/oauth/revoke", data={"client_id": CHATGPT_ID, "token": g_tok["refresh_token"]})
    # Gemini token remains active
    g_headers = initialize(public, g_tok["access_token"])
    ok_call = public.post(
        "/mcp",
        headers=g_headers,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "current_time", "arguments": {}}},
    )
    assert not rpc_response(ok_call)["result"]["isError"]

    # ChatGPT continues to work with mcp:write and sees write tools
    cg_code = authorize_code(public, client_id=CHATGPT_ID, redirect_uri=CHATGPT_REDIRECT, scope="mcp:read mcp:write offline_access")
    cg_tok = public.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CHATGPT_ID,
            "code": cg_code,
            "redirect_uri": CHATGPT_REDIRECT,
            "code_verifier": VERIFIER,
            "resource": BASE + "/mcp",
        },
    )
    assert cg_tok.status_code == 200
    cg_headers = initialize(public, cg_tok.json()["access_token"])
    cg_tools = {
        t["name"]
        for t in rpc_response(
            public.post("/mcp", headers=cg_headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        )["result"]["tools"]
    }
    assert "worker_execute" in cg_tools

    # Claude continues to see write tools and receive HTTP 403 step-up
    cl_code = authorize_code(public, client_id=CLAUDE_ID, redirect_uri=CLAUDE_REDIRECT, scope="mcp:read offline_access")
    cl_tok = public.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLAUDE_ID,
            "code": cl_code,
            "redirect_uri": CLAUDE_REDIRECT,
            "code_verifier": VERIFIER,
            "resource": BASE + "/mcp",
        },
    )
    assert cl_tok.status_code == 200
    cl_headers = initialize(public, cl_tok.json()["access_token"])
    step_up = public.post(
        "/mcp",
        headers=cl_headers,
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "worker_execute", "arguments": {}}},
    )
    assert step_up.status_code == 403
