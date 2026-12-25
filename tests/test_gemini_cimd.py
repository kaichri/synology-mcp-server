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

from listeners import (
    ADMIN_READ_TOOLS,
    ADMIN_TOOLS,
    OPENPORTFOLIO_TOOLS,
    READ_ONLY_CLIENT_LOCAL_TOOLS,
    WRITE_TOOLS,
    create_apps,
)
from oauth_admin import revoke_client_grants
from oauth_config import OAuthConfig, validate_gemini_cimd
from oauth_store import digest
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
GEMINI_SANDBOX_ALT_REDIRECT = f"https://oauth-redirect-sandbox.googleusercontent.com/a/{TEST_PROVIDER_ID}"
GEMINI_TEST_ALT_REDIRECT = f"https://oauth-redirect-test.googleusercontent.com/a/{TEST_PROVIDER_ID}"
GEMINI_ALT_PATH_REDIRECT = f"https://oauth-redirect.googleusercontent.com/a/{TEST_PROVIDER_ID}"
GEMINI_NON_PROD_REDIRECTS = (
    GEMINI_SANDBOX_REDIRECT,
    GEMINI_TEST_REDIRECT,
    GEMINI_SANDBOX_ALT_REDIRECT,
    GEMINI_TEST_ALT_REDIRECT,
    GEMINI_ALT_PATH_REDIRECT,
)
OTHER_GEMINI_CLIENT_ID = "https://accountlinking.google.com/clientidmetadata/user_bound_provider/user_bound_custom-mcp-99999999999999999999other"

GEMINI_META = {
    "client_id": GEMINI_CLIENT_ID,
    "client_name": "Google",
    "redirect_uris": [
        GEMINI_SANDBOX_REDIRECT,
        GEMINI_TEST_REDIRECT,
        GEMINI_REDIRECT,
        GEMINI_SANDBOX_ALT_REDIRECT,
        GEMINI_TEST_ALT_REDIRECT,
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
    assert "form-action 'self';" in response.headers["content-security-policy"]
    fields = dict(re.findall(r'name="(request_id|csrf)" value="([^"]+)"', response.text))
    fields.update(username="owner", password=PASSWORD, decision="allow")
    if "offline_access" in params.get("scope", "").split():
        fields["offline_access"] = "1"
    response = public.post("/oauth/authorize", data=fields, headers={"Origin": BASE}, follow_redirects=False)
    assert response.status_code == 200, response.text
    refresh = response.headers.get("refresh", "")
    assert refresh.startswith("0;url="), response.headers
    assert "form-action 'self';" in response.headers["content-security-policy"]
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"
    callback = urlsplit(refresh.removeprefix("0;url="))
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
    *GEMINI_NON_PROD_REDIRECTS,
    "https://evil.example/cb",
])
def test_gemini_cimd_pins_runtime_redirect_to_exact_configured_uri(gemini_apps, disallowed_redirect):
    _, public, _, _ = gemini_apps
    resp = public.get("/oauth/authorize", params=auth_params(redirect_uri=disallowed_redirect))
    assert resp.status_code == 400


@pytest.mark.parametrize("non_ascii_id", [
    "gemini-ümlaut",
    f"https://accountlinking.google.com/clientidmetadata/user_bound_provider/{TEST_PROVIDER_ID}-ü",
    "https://accountlinking.google.com/clientidmetadata/user_bound_provider/user_bound_custom-mcp-🔐",
])
def test_non_ascii_client_id_rejected_cleanly_without_500(gemini_apps, non_ascii_id):
    _, public, oauth, requested = gemini_apps

    auth_resp = public.get("/oauth/authorize", params=auth_params(client_id=non_ascii_id))
    assert auth_resp.status_code == 400
    assert auth_resp.json()["error"] == "invalid_client"

    token_resp = public.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "client_id": non_ascii_id,
        "code": "fake-code",
        "redirect_uri": GEMINI_REDIRECT,
        "code_verifier": VERIFIER,
        "resource": BASE + "/mcp",
    })
    assert token_resp.status_code in (400, 401)
    assert token_resp.json()["error"] == "invalid_client"

    revoke_resp = public.post("/oauth/revoke", data={"client_id": non_ascii_id, "token": "fake-token"})
    assert revoke_resp.status_code == 401
    assert revoke_resp.json()["error"] == "invalid_client"

    assert oauth.is_gemini_client(non_ascii_id) is False
    assert oauth.is_allowed_client_id(non_ascii_id) is False
    assert requested == []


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

    # OpenPortfolio tools are BOTH hidden from tools/list AND blocked on direct tools/call
    assert not (names & OPENPORTFOLIO_TOOLS)
    op_resp = public.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "openportfolio_overview", "arguments": {}}},
    )
    op_result = rpc_response(op_resp)["result"]
    assert op_result["isError"] is True
    assert "not permitted for read-only clients" in op_result["content"][0]["text"]

    # Unknown / unclassified local tools are blocked fail-closed
    unk_resp = public.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {"name": "unclassified_future_tool", "arguments": {}}},
    )
    unk_result = rpc_response(unk_resp)["result"]
    assert unk_result["isError"] is True
    assert "not permitted for read-only clients" in unk_result["content"][0]["text"]


def test_all_registered_tools_are_explicitly_classified():
    schemas = json.load(open("tests/tool_schemas.json", encoding="utf-8"))
    registered = set(schemas.keys() if isinstance(schemas, dict) else [t["name"] for t in schemas]) | {"web_search_multi"}
    classified = READ_ONLY_CLIENT_LOCAL_TOOLS | OPENPORTFOLIO_TOOLS | WRITE_TOOLS | ADMIN_READ_TOOLS
    assert registered <= classified, f"Unclassified tools: {registered - classified}"
    assert not (READ_ONLY_CLIENT_LOCAL_TOOLS & WRITE_TOOLS)
    assert not (READ_ONLY_CLIENT_LOCAL_TOOLS & ADMIN_TOOLS)


def test_gemini_parqet_mirrored_tools_enforce_read_only_hint(gemini_apps, monkeypatch):
    _, public, oauth, _ = gemini_apps
    fake_tools = [
        {"name": "parqet_portfolio_summary", "description": "Read summary", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}},
        {"name": "parqet_activity_create", "description": "Create activity", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": False}},
        {"name": "parqet_unannotated_action", "description": "Unknown", "inputSchema": {"type": "object"}},
    ]

    async def fake_listed():
        return fake_tools

    async def fake_handles(name):
        return name.startswith("parqet_")

    async def fake_call(name, arguments, may_write):
        tool = next((t for t in fake_tools if t["name"] == name), None)
        if not (tool and isinstance(tool.get("annotations"), dict) and tool["annotations"].get("readOnlyHint") is True):
            if not may_write:
                return None
        return {"content": [{"type": "text", "text": "ok"}], "isError": False}

    monkeypatch.setattr(oauth.parqet, "listed", fake_listed)
    monkeypatch.setattr(oauth.parqet, "handles", fake_handles)
    monkeypatch.setattr(oauth.parqet, "call", fake_call)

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
    names = {t["name"] for t in listed}
    assert "parqet_portfolio_summary" in names
    assert "parqet_activity_create" not in names
    assert "parqet_unannotated_action" not in names

    # Read-only Parqet tool succeeds
    ok = rpc_response(public.post(
        "/mcp", headers=headers,
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "parqet_portfolio_summary", "arguments": {}}},
    ))["result"]
    assert ok["isError"] is False

    # Write, unannotated, and unknown Parqet tools are rejected with insufficient_scope
    for idx, name in enumerate(("parqet_activity_create", "parqet_unannotated_action", "parqet_unknown_tool"), start=4):
        denied = rpc_response(public.post(
            "/mcp", headers=headers,
            json={"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": name, "arguments": {}}},
        ))["result"]
        assert denied["isError"] is True, name
        assert "mcp:write scope is required" in denied["content"][0]["text"], name


# --- WP2 (M-02): Deactivation, client-specific revocation & reactivation ---

def test_gemini_deactivation_invalidates_access_and_refresh_tokens_without_affecting_chatgpt(tmp_path, password_hash, gemini_cimd):
    db_path = str(tmp_path / "oauth.sqlite3")
    cfg_on = OAuthConfig(
        BASE, "owner", password_hash, database=db_path,
        gemini_client_id=GEMINI_CLIENT_ID, gemini_redirect_uri=GEMINI_REDIRECT,
    )
    _, ext_on, oauth_on = create_apps(mcp, cfg_on)
    oauth_on.store.cache_client(CHATGPT_ID, CHATGPT_META)
    with TestClient(ext_on, base_url=BASE) as public_on:
        g_code = authorize_code(public_on)
        g_tok = public_on.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
            "code": g_code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
        }).json()
        cg_code = authorize_code(public_on, client_id=CHATGPT_ID, redirect_uri=CHATGPT_REDIRECT)
        cg_tok = public_on.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": CHATGPT_ID,
            "code": cg_code, "redirect_uri": CHATGPT_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
        }).json()
    oauth_on.store.close()

    # Deactivate Gemini (unset env vars) on the same SQLite database
    cfg_off = OAuthConfig(BASE, "owner", password_hash, database=db_path)
    _, ext_off, oauth_off = create_apps(mcp, cfg_off)
    try:
        with TestClient(ext_off, base_url=BASE) as public_off:
            # Gemini access token is immediately rejected
            assert public_off.post(
                "/mcp",
                headers={"Authorization": "Bearer " + g_tok["access_token"], "Accept": "application/json, text/event-stream"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            ).status_code == 401
            # Gemini refresh token is immediately rejected
            ref_denied = public_off.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
                "refresh_token": g_tok["refresh_token"], "resource": BASE + "/mcp",
            })
            assert ref_denied.status_code in (400, 401)
            assert ref_denied.json()["error"] == "invalid_client"
            # ChatGPT access & refresh tokens remain valid
            cg_headers = initialize(public_off, cg_tok["access_token"])
            assert not rpc_response(public_off.post(
                "/mcp", headers=cg_headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "current_time", "arguments": {}}},
            ))["result"]["isError"]
            assert public_off.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": CHATGPT_ID,
                "refresh_token": cg_tok["refresh_token"], "resource": BASE + "/mcp",
            }).status_code == 200
    finally:
        oauth_off.store.close()


def test_revoke_client_permanently_revokes_only_gemini_and_survives_reactivation(tmp_path, password_hash, gemini_cimd):
    db_path = str(tmp_path / "oauth.sqlite3")
    cfg = OAuthConfig(
        BASE, "owner", password_hash, database=db_path,
        gemini_client_id=GEMINI_CLIENT_ID, gemini_redirect_uri=GEMINI_REDIRECT,
    )
    _, ext, oauth = create_apps(mcp, cfg)
    oauth.store.cache_client(CHATGPT_ID, CHATGPT_META)
    oauth.store.cache_client(CLAUDE_ID, CLAUDE_META)
    with TestClient(ext, base_url=BASE) as public:
        g_code = authorize_code(public)
        g_tok = public.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
            "code": g_code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
        }).json()
        cg_code = authorize_code(public, client_id=CHATGPT_ID, redirect_uri=CHATGPT_REDIRECT)
        cg_tok = public.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": CHATGPT_ID,
            "code": cg_code, "redirect_uri": CHATGPT_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
        }).json()
        cl_code = authorize_code(public, client_id=CLAUDE_ID, redirect_uri=CLAUDE_REDIRECT)
        cl_tok = public.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": CLAUDE_ID,
            "code": cl_code, "redirect_uri": CLAUDE_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
        }).json()
    oauth.store.close()

    tokens_revoked, _, _ = revoke_client_grants(db_path, GEMINI_CLIENT_ID)
    assert tokens_revoked == 1

    # Re-enable Gemini on the same DB: revoked Gemini tokens stay permanently invalid
    _, ext2, oauth2 = create_apps(mcp, cfg)
    try:
        with TestClient(ext2, base_url=BASE) as public2:
            assert public2.get("/mcp", headers={"Authorization": "Bearer " + g_tok["access_token"]}).status_code == 401
            assert public2.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
                "refresh_token": g_tok["refresh_token"], "resource": BASE + "/mcp",
            }).status_code == 400
            # ChatGPT & Claude tokens remain completely valid
            assert initialize(public2, cg_tok["access_token"])
            assert initialize(public2, cl_tok["access_token"])
    finally:
        oauth2.store.close()


# --- WP4 (L-01): State-length boundary tests ---

def test_state_length_limits_preserved_for_chatgpt_claude_and_extended_for_gemini(gemini_apps):
    _, public, _, _ = gemini_apps
    for cid, redir in ((CHATGPT_ID, CHATGPT_REDIRECT), (CLAUDE_ID, CLAUDE_REDIRECT)):
        assert public.get("/oauth/authorize", params=auth_params(client_id=cid, redirect_uri=redir, state="x" * 2048)).status_code == 200
        too_long = public.get("/oauth/authorize", params=auth_params(client_id=cid, redirect_uri=redir, state="x" * 2049), follow_redirects=False)
        assert too_long.status_code == 302
        assert parse_qs(urlsplit(too_long.headers["location"]).query)["error"] == ["invalid_request"]

    assert public.get("/oauth/authorize", params=auth_params(state="g" * 4096)).status_code == 200
    g_too_long = public.get("/oauth/authorize", params=auth_params(state="g" * 4097), follow_redirects=False)
    assert g_too_long.status_code == 302
    assert parse_qs(urlsplit(g_too_long.headers["location"]).query)["error"] == ["invalid_request"]


# --- WP5 (L-02): Refresh replay, code binding, scope escalation, SSRF/TLS/cache proofs ---

def test_gemini_refresh_token_replay_revokes_entire_family_without_affecting_chatgpt(gemini_apps):
    _, public, _, _ = gemini_apps
    g_code = authorize_code(public)
    tok1 = public.post("/oauth/token", data={
        "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
        "code": g_code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
    }).json()
    cg_code = authorize_code(public, client_id=CHATGPT_ID, redirect_uri=CHATGPT_REDIRECT)
    cg_tok = public.post("/oauth/token", data={
        "grant_type": "authorization_code", "client_id": CHATGPT_ID,
        "code": cg_code, "redirect_uri": CHATGPT_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
    }).json()

    tok2 = public.post("/oauth/token", data={
        "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
        "refresh_token": tok1["refresh_token"], "resource": BASE + "/mcp",
    }).json()
    assert tok2["refresh_token"] != tok1["refresh_token"]

    # Replay spent refresh token tok1 -> rejected AND revokes tok2 (entire family)
    replay = public.post("/oauth/token", data={
        "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
        "refresh_token": tok1["refresh_token"], "resource": BASE + "/mcp",
    })
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"
    assert public.get("/mcp", headers={"Authorization": "Bearer " + tok2["access_token"]}).status_code == 401
    assert public.post("/oauth/token", data={
        "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
        "refresh_token": tok2["refresh_token"], "resource": BASE + "/mcp",
    }).status_code == 400
    # ChatGPT token remains unaffected
    assert initialize(public, cg_tok["access_token"])


def test_gemini_code_binding_replay_and_scope_escalation_blocked(gemini_apps):
    _, public, _, _ = gemini_apps
    code = authorize_code(public)

    # Wrong redirect_uri (all 5 non-production Google URIs) -> rejected on /oauth/token
    for bad_redir in GEMINI_NON_PROD_REDIRECTS:
        assert public.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
            "code": code, "redirect_uri": bad_redir, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
        }).status_code == 400

    # Wrong PKCE verifier -> rejected
    assert public.post("/oauth/token", data={
        "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
        "code": code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": "z" * 64, "resource": BASE + "/mcp",
    }).status_code == 400

    # Wrong resource -> rejected
    assert public.post("/oauth/token", data={
        "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
        "code": code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": VERIFIER, "resource": "https://other.example/mcp",
    }).status_code == 400

    # Cross-client code exchange -> rejected
    assert public.post("/oauth/token", data={
        "grant_type": "authorization_code", "client_id": CHATGPT_ID,
        "code": code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
    }).status_code == 400

    # Valid exchange succeeds, then code replay revokes the issued token family
    tok = public.post("/oauth/token", data={
        "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
        "code": code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
    }).json()
    assert "access_token" in tok

    # Scope escalation on refresh -> rejected
    for esc_scope in ("mcp:read mcp:write", "mcp:write", "mcp:read mcp:admin:read"):
        esc = public.post("/oauth/token", data={
            "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
            "refresh_token": tok["refresh_token"], "scope": esc_scope, "resource": BASE + "/mcp",
        })
        assert esc.status_code == 400, esc_scope
        assert esc.json()["error"] == "invalid_scope", esc_scope

    # Authorization code replay revokes the issued family
    assert public.post("/oauth/token", data={
        "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
        "code": code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
    }).status_code == 400
    assert public.get("/mcp", headers={"Authorization": "Bearer " + tok["access_token"]}).status_code == 401


def test_gemini_cimd_transport_hardening_url_normalization_and_cache_fallback(tmp_path, password_hash, monkeypatch):
    # URL normalization edge cases fail closed
    for bad_id in (
        GEMINI_CLIENT_ID.upper(),
        GEMINI_CLIENT_ID.replace("https://accountlinking.google.com", "https://accountlinking.google.com:443"),
        GEMINI_CLIENT_ID + "/",
        GEMINI_CLIENT_ID + "/../" + TEST_PROVIDER_ID,
        GEMINI_CLIENT_ID.replace("/", "%2f"),
        " " + GEMINI_CLIENT_ID,
    ):
        with pytest.raises(ValueError):
            validate_gemini_cimd(bad_id, GEMINI_REDIRECT)

    cfg = OAuthConfig(
        BASE, "owner", password_hash, database=str(tmp_path / "oauth.sqlite3"),
        gemini_client_id=GEMINI_CLIENT_ID, gemini_redirect_uri=GEMINI_REDIRECT,
    )
    _, _, oauth = create_apps(mcp, cfg)
    try:
        captured_kwargs = {}
        real_client = httpx.Client

        def spy_client(**kwargs):
            captured_kwargs.update(kwargs)
            return real_client(
                transport=httpx.MockTransport(lambda req: httpx.Response(200, json=GEMINI_META)),
                **kwargs,
            )

        monkeypatch.setattr("oauth_server.httpx.Client", spy_client)
        assert oauth.query_client(GEMINI_CLIENT_ID) is not None
        assert captured_kwargs["timeout"] == 5
        assert captured_kwargs["follow_redirects"] is False
        assert captured_kwargs["trust_env"] is False
        assert captured_kwargs.get("verify", True) is not False

        # Stale cache fallback (< 86400s) on 503 and ReadTimeout, fail-closed on 404
        now = int(time.time())
        oauth.store.execute("INSERT OR REPLACE INTO clients VALUES (?, ?, ?)", (GEMINI_CLIENT_ID, json.dumps(GEMINI_META), now - 7200))
        monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(transport=httpx.MockTransport(lambda req: httpx.Response(503)), **kwargs))
        assert oauth.query_client(GEMINI_CLIENT_ID) is not None
        monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(transport=httpx.MockTransport(lambda req: (_ for _ in ()).throw(httpx.ReadTimeout("timeout"))), **kwargs))
        assert oauth.query_client(GEMINI_CLIENT_ID) is not None
        monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(transport=httpx.MockTransport(lambda req: httpx.Response(404)), **kwargs))
        assert oauth.query_client(GEMINI_CLIENT_ID) is None

        # Expired cache (> 86400s) fails closed on transient errors
        oauth.store.execute("INSERT OR REPLACE INTO clients VALUES (?, ?, ?)", (GEMINI_CLIENT_ID, json.dumps(GEMINI_META), now - 90000))
        monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(transport=httpx.MockTransport(lambda req: httpx.Response(503)), **kwargs))
        assert oauth.query_client(GEMINI_CLIENT_ID) is None
    finally:
        oauth.store.close()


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


# --- Option B: Optional MCP_OAUTH_GEMINI_ALLOW_WRITE parity tests ---

def test_gemini_allow_write_config_validation_and_env(tmp_path, password_hash, monkeypatch):
    # Default is False
    cfg_default = OAuthConfig(
        BASE, "owner", password_hash, database=str(tmp_path / "d.sqlite3"),
        gemini_client_id=GEMINI_CLIENT_ID, gemini_redirect_uri=GEMINI_REDIRECT,
    )
    assert cfg_default.gemini_allow_write is False

    # Cannot enable write without active Gemini CIMD config
    with pytest.raises(ValueError):
        OAuthConfig(BASE, "owner", password_hash, database=str(tmp_path / "b1.sqlite3"), gemini_allow_write=True)

    # Non-boolean value rejected
    with pytest.raises(ValueError):
        OAuthConfig(
            BASE, "owner", password_hash, database=str(tmp_path / "b2.sqlite3"),
            gemini_client_id=GEMINI_CLIENT_ID, gemini_redirect_uri=GEMINI_REDIRECT,
            gemini_allow_write="true",  # type: ignore[arg-type]
        )

    # Invalid env var rejected by from_env()
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", BASE)
    monkeypatch.setenv("MCP_OAUTH_USERNAME", "owner")
    monkeypatch.setenv("MCP_OAUTH_PASSWORD_HASH", password_hash)
    monkeypatch.setenv("MCP_OAUTH_DATABASE", str(tmp_path / "env.sqlite3"))
    monkeypatch.setenv("MCP_OAUTH_GEMINI_CLIENT_ID", GEMINI_CLIENT_ID)
    monkeypatch.setenv("MCP_OAUTH_GEMINI_REDIRECT_URI", GEMINI_REDIRECT)
    monkeypatch.setenv("MCP_OAUTH_GEMINI_ALLOW_WRITE", "yes")
    with pytest.raises(ValueError):
        OAuthConfig.from_env()
    monkeypatch.setenv("MCP_OAUTH_GEMINI_ALLOW_WRITE", "true")
    cfg_env = OAuthConfig.from_env()
    assert cfg_env.gemini_allow_write is True


def test_gemini_write_opt_in_step_up_consent_write_call_and_admin_exclusion(tmp_path, password_hash, gemini_cimd, monkeypatch):
    cfg = OAuthConfig(
        BASE, "owner", password_hash, database=str(tmp_path / "oauth.sqlite3"),
        gemini_client_id=GEMINI_CLIENT_ID, gemini_redirect_uri=GEMINI_REDIRECT,
        gemini_allow_write=True,
    )
    _, external, oauth = create_apps(mcp, cfg)
    try:
        # Mock Parqet with a read-only and a write tool to verify scope parity
        fake_parqet = [
            {"name": "parqet_summary", "description": "Read", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}},
            {"name": "parqet_create_activity", "description": "Write", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": False}},
        ]
        parqet_calls = []

        async def fake_listed():
            return fake_parqet

        async def fake_handles(name):
            return name.startswith("parqet_")

        async def fake_call(name, arguments, may_write):
            tool = next((t for t in fake_parqet if t["name"] == name), None)
            if not (tool and isinstance(tool.get("annotations"), dict) and tool["annotations"].get("readOnlyHint") is True):
                if not may_write:
                    return None
            parqet_calls.append((name, may_write))
            return {"content": [{"type": "text", "text": "parqet-ok"}], "isError": False}

        monkeypatch.setattr(oauth.parqet, "listed", fake_listed)
        monkeypatch.setattr(oauth.parqet, "handles", fake_handles)
        monkeypatch.setattr(oauth.parqet, "call", fake_call)

        with TestClient(external, base_url=BASE) as public:
            # 1. Read-only token still stays read-only and triggers HTTP 403 step-up on WRITE_TOOLS
            r_code = authorize_code(public, scope="mcp:read offline_access")
            r_tok = public.post("/oauth/token", data={
                "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
                "code": r_code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
            }).json()
            r_headers = initialize(public, r_tok["access_token"])

            r_tools = {
                t["name"]
                for t in rpc_response(public.post("/mcp", headers=r_headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}))["result"]["tools"]
            }
            assert "worker_execute" in r_tools
            assert "parqet_summary" in r_tools
            assert "parqet_create_activity" not in r_tools
            assert not (r_tools & ADMIN_TOOLS)

            step_up = public.post(
                "/mcp", headers=r_headers,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "worker_execute", "arguments": {}}},
            )
            assert step_up.status_code == 403
            assert 'error="insufficient_scope"' in step_up.headers["www-authenticate"]
            assert 'scope="mcp:read mcp:write"' in step_up.headers["www-authenticate"]
            step_up_result = step_up.json()["result"]
            assert step_up_result["isError"] is True
            assert step_up_result["_meta"]["mcp/www_authenticate"]

            # Read-only refresh cannot escalate to mcp:write
            esc = public.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
                "refresh_token": r_tok["refresh_token"], "scope": "mcp:read mcp:write", "resource": BASE + "/mcp",
            })
            assert esc.status_code == 400
            assert esc.json()["error"] == "invalid_scope"

            # 2. Admin scopes remain permanently excluded even when gemini_allow_write=True
            for admin_scope in ("mcp:read mcp:admin:read", "mcp:read mcp:admin:write"):
                denied = public.get("/oauth/authorize", params=auth_params(scope=admin_scope), follow_redirects=False)
                assert denied.status_code == 302
                assert parse_qs(urlsplit(denied.headers["location"]).query)["error"] == ["invalid_scope"]

            # 3. Explicit consent for mcp:write displays German write warning and authorizes write calls
            consent_page = public.get("/oauth/authorize", params=auth_params(scope="mcp:read mcp:write offline_access"))
            assert consent_page.status_code == 200
            assert "Schreibende Werkzeuge verwenden" in consent_page.text
            w_code = authorize_code(public, scope="mcp:read mcp:write offline_access")
            w_tok = public.post("/oauth/token", data={
                "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
                "code": w_code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
            }).json()
            assert set(w_tok["scope"].split()) == {"mcp:read", "mcp:write", "offline_access"}
            w_headers = initialize(public, w_tok["access_token"])

            w_tools = {
                t["name"]
                for t in rpc_response(public.post("/mcp", headers=w_headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}))["result"]["tools"]
            }
            assert "parqet_create_activity" in w_tools
            assert not (w_tools & ADMIN_TOOLS)

            # Parqet write tool succeeds with authorized mcp:write token
            pw = rpc_response(public.post(
                "/mcp", headers=w_headers,
                json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "parqet_create_activity", "arguments": {}}},
            ))["result"]
            assert pw["isError"] is False
            assert parqet_calls == [("parqet_create_activity", True)]

            # Regular CK MCP write tool passes OAuth scope check (reaches tool handler, not insufficient_scope)
            oc_write = rpc_response(public.post(
                "/mcp", headers=w_headers,
                json={"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "openclaw_cron_add", "arguments": {}}},
            ))["result"]
            assert "mcp:write scope is required" not in oc_write["content"][0]["text"]

            # Admin tools and OpenPortfolio remain blocked by their own gates
            adm = rpc_response(public.post(
                "/mcp", headers=w_headers,
                json={"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "worker_providers_list", "arguments": {}}},
            ))["result"]
            assert adm["isError"] is True
            assert "mcp:admin:read scope is required" in adm["content"][0]["text"]

            op = json.loads(rpc_response(public.post(
                "/mcp", headers=w_headers,
                json={"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "openportfolio_overview", "arguments": {}}},
            ))["result"]["content"][0]["text"])
            assert op["ok"] is False
            assert op["error"]["code"] in ("NOT_CONFIGURED", "FORBIDDEN")

            # Write token refresh rotation & replay family revocation
            w_rot = public.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
                "refresh_token": w_tok["refresh_token"], "resource": BASE + "/mcp",
            })
            assert w_rot.status_code == 200
            assert public.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
                "refresh_token": w_tok["refresh_token"], "resource": BASE + "/mcp",
            }).status_code == 400
            assert public.get("/mcp", headers={"Authorization": "Bearer " + w_rot.json()["access_token"]}).status_code == 401
    finally:
        oauth.store.close()


def test_disabling_gemini_allow_write_immediately_blocks_existing_write_tokens(tmp_path, password_hash, gemini_cimd):
    db_path = str(tmp_path / "oauth.sqlite3")
    cfg_write = OAuthConfig(
        BASE, "owner", password_hash, database=db_path,
        gemini_client_id=GEMINI_CLIENT_ID, gemini_redirect_uri=GEMINI_REDIRECT,
        gemini_allow_write=True,
    )
    _, ext_w, oauth_w = create_apps(mcp, cfg_write)
    oauth_w.store.cache_client(CHATGPT_ID, CHATGPT_META)
    with TestClient(ext_w, base_url=BASE) as public_w:
        gw_code = authorize_code(public_w, scope="mcp:read mcp:write offline_access")
        gw_tok = public_w.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
            "code": gw_code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
        }).json()
        gr_code = authorize_code(public_w, scope="mcp:read offline_access")
        gr_tok = public_w.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
            "code": gr_code, "redirect_uri": GEMINI_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
        }).json()
        cg_code = authorize_code(public_w, client_id=CHATGPT_ID, redirect_uri=CHATGPT_REDIRECT, scope="mcp:read mcp:write offline_access")
        cg_tok = public_w.post("/oauth/token", data={
            "grant_type": "authorization_code", "client_id": CHATGPT_ID,
            "code": cg_code, "redirect_uri": CHATGPT_REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp",
        }).json()
    oauth_w.store.close()

    # Switch MCP_OAUTH_GEMINI_ALLOW_WRITE back to False
    # Also issue an in-flight write authorization code while write is still enabled (B-L-01)
    _, ext_code, oauth_code = create_apps(mcp, cfg_write)
    with TestClient(ext_code, base_url=BASE) as public_code:
        in_flight_write_code = authorize_code(public_code, scope="mcp:read mcp:write offline_access")
    oauth_code.store.close()

    cfg_ro = OAuthConfig(
        BASE, "owner", password_hash, database=db_path,
        gemini_client_id=GEMINI_CLIENT_ID, gemini_redirect_uri=GEMINI_REDIRECT,
        gemini_allow_write=False,
    )
    _, ext_ro, oauth_ro = create_apps(mcp, cfg_ro)
    try:
        with TestClient(ext_ro, base_url=BASE) as public_ro:
            # In-flight Gemini WRITE authorization code is rejected at token exchange (B-L-01)
            code_denied = public_ro.post("/oauth/token", data={
                "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
                "code": in_flight_write_code, "redirect_uri": GEMINI_REDIRECT,
                "code_verifier": VERIFIER, "resource": BASE + "/mcp",
            })
            assert code_denied.status_code == 400
            assert code_denied.json()["error"] == "invalid_grant"

            # Existing Gemini WRITE access & refresh tokens are immediately rejected
            assert public_ro.get("/mcp", headers={"Authorization": "Bearer " + gw_tok["access_token"]}).status_code == 401
            assert public_ro.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
                "refresh_token": gw_tok["refresh_token"], "resource": BASE + "/mcp",
            }).status_code == 400

            # Existing Gemini READ-ONLY access & refresh tokens continue working
            assert initialize(public_ro, gr_tok["access_token"])
            assert public_ro.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
                "refresh_token": gr_tok["refresh_token"], "resource": BASE + "/mcp",
            }).status_code == 200

            # Existing ChatGPT WRITE access & refresh tokens remain completely valid
            assert initialize(public_ro, cg_tok["access_token"])
            assert public_ro.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": CHATGPT_ID,
                "refresh_token": cg_tok["refresh_token"], "resource": BASE + "/mcp",
            }).status_code == 200
    finally:
        oauth_ro.store.close()

    # Permanent revoke-client survives later reactivation of gemini_allow_write=True
    revoke_client_grants(db_path, GEMINI_CLIENT_ID)
    _, ext_w2, oauth_w2 = create_apps(mcp, cfg_write)
    try:
        with TestClient(ext_w2, base_url=BASE) as public_w2:
            assert public_w2.get("/mcp", headers={"Authorization": "Bearer " + gw_tok["access_token"]}).status_code == 401
            assert public_w2.post("/oauth/token", data={
                "grant_type": "refresh_token", "client_id": GEMINI_CLIENT_ID,
                "refresh_token": gw_tok["refresh_token"], "resource": BASE + "/mcp",
            }).status_code == 400
    finally:
        oauth_w2.store.close()


@pytest.mark.parametrize("gemini_enabled,gemini_allow_write,expected_scope", [
    (False, False, "mcp:read"),
    (False, True, "mcp:read"),
    (True, False, "mcp:read"),
    (True, True, None),
])
def test_v0111_initial_401_scope_matrix(tmp_path, password_hash, gemini_enabled, gemini_allow_write, expected_scope):
    """M-01: 401 omits scope only when both gemini_enabled and gemini_allow_write are True."""
    from types import SimpleNamespace
    from listeners import _initial_auth_scope
    assert _initial_auth_scope(SimpleNamespace(
        gemini_enabled=gemini_enabled, gemini_allow_write=gemini_allow_write
    )) == expected_scope
    if gemini_allow_write and not gemini_enabled:
        with pytest.raises(ValueError, match="MCP_OAUTH_GEMINI_ALLOW_WRITE"):
            OAuthConfig(
                BASE, "owner", password_hash, database=str(tmp_path / "oauth_matrix.sqlite3"), legacy_token="",
                gemini_client_id="", gemini_redirect_uri="", gemini_allow_write=True,
            )
        return
    cfg = OAuthConfig(
        BASE, "owner", password_hash, database=str(tmp_path / "oauth_matrix.sqlite3"), legacy_token="",
        gemini_client_id=GEMINI_CLIENT_ID if gemini_enabled else "",
        gemini_redirect_uri=GEMINI_REDIRECT if gemini_enabled else "",
        gemini_allow_write=gemini_allow_write,
    )
    assert _initial_auth_scope(cfg) == expected_scope
    _, ext, oauth = create_apps(mcp, cfg)
    try:
        with TestClient(ext, base_url=BASE) as public:
            unauth = public.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                               "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                                          "clientInfo": {"name": "client", "version": "1"}}},
                                 headers={"Accept": "application/json, text/event-stream"})
            assert unauth.status_code == 401
            expected_header = f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource"'
            if expected_scope:
                expected_header += f', scope="{expected_scope}"'
            assert unauth.headers["www-authenticate"] == expected_header
    finally:
        oauth.store.close()


def test_v0111_401_scope_discovery_depends_on_allow_write_and_preserves_403_step_up(tmp_path, password_hash, gemini_cimd):
    """401 omits scope only when Gemini write is enabled; read-only mode keeps scope=mcp:read and 403 step-up is preserved."""
    db_path = str(tmp_path / "oauth_v0111.sqlite3")
    cfg_ro = OAuthConfig(
        BASE, "owner", password_hash, database=db_path, legacy_token="",
        gemini_client_id=GEMINI_CLIENT_ID, gemini_redirect_uri=GEMINI_REDIRECT, gemini_allow_write=False,
    )
    cfg_write = OAuthConfig(
        BASE, "owner", password_hash, database=db_path, legacy_token="",
        gemini_client_id=GEMINI_CLIENT_ID, gemini_redirect_uri=GEMINI_REDIRECT, gemini_allow_write=True,
    )

    # 1. Read-only mode: 401 keeps scope="mcp:read" so new Gemini read-only connections do not fail with invalid_scope.
    _, ext_ro, oauth_ro = create_apps(mcp, cfg_ro)
    try:
        with TestClient(ext_ro, base_url=BASE) as public_ro:
            unauth_ro = public_ro.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                     "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                                                "clientInfo": {"name": "gemini", "version": "1"}}},
                                       headers={"Accept": "application/json, text/event-stream"})
            assert unauth_ro.status_code == 401
            assert unauth_ro.headers["www-authenticate"] == (
                f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource", scope="mcp:read"')
            # Explicit write request still fails closed in read-only mode.
            denied_write = public_ro.get("/oauth/authorize", params=auth_params(scope="mcp:read mcp:write offline_access"),
                                         follow_redirects=False)
            assert denied_write.status_code == 302
            assert parse_qs(urlsplit(denied_write.headers["location"]).query)["error"] == ["invalid_scope"]
            # Read-only grant succeeds cleanly and is preserved across mode change.
            ro_code = authorize_code(public_ro, scope="mcp:read offline_access")
            ro_resp = public_ro.post("/oauth/token", data={
                "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
                "code": ro_code, "redirect_uri": GEMINI_REDIRECT,
                "code_verifier": VERIFIER, "resource": BASE + "/mcp",
            })
            assert ro_resp.status_code == 200
            ro_tok = ro_resp.json()
            assert ro_tok["scope"] == "mcp:read offline_access"
    finally:
        oauth_ro.store.close()

    # 2. Write-enabled mode: 401 omits scope="mcp:read" so clients discover scopes_supported (mcp:read, mcp:write).
    _, ext_w, oauth_w = create_apps(mcp, cfg_write)
    try:
        with TestClient(ext_w, base_url=BASE) as public_w:
            unauth_w = public_w.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                   "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                                              "clientInfo": {"name": "gemini", "version": "1"}}},
                                     headers={"Accept": "application/json, text/event-stream"})
            assert unauth_w.status_code == 401
            assert unauth_w.headers["www-authenticate"] == (
                f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource"')
            assert "scope=" not in unauth_w.headers["www-authenticate"]

            prm = public_w.get("/.well-known/oauth-protected-resource").json()
            assert prm["scopes_supported"] == ["mcp:read", "mcp:write"]

            # Existing read-only token is NOT escalated and still triggers 403 insufficient_scope on write calls.
            ro_headers = initialize(public_w, ro_tok["access_token"])
            step_up = public_w.post("/mcp", json={"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                                                  "params": {"name": "openclaw_resource_update", "arguments": {}}},
                                    headers=ro_headers)
            assert step_up.status_code == 403
            assert 'error="insufficient_scope"' in step_up.headers["www-authenticate"]
            assert 'scope="mcp:read mcp:write"' in step_up.headers["www-authenticate"]

            # New Gemini authorization with discovered scopes displays write warning and uses Refresh redirect page.
            consent = public_w.get("/oauth/authorize", params=auth_params(scope="mcp:read mcp:write offline_access"))
            assert consent.status_code == 200
            assert "Schreibende Werkzeuge verwenden" in consent.text
            assert "form-action 'self';" in consent.headers["content-security-policy"]
            assert "<title>CK MCP Anmeldung</title>" in consent.text
            assert "<h1>CK MCP</h1>" in consent.text
            assert "Synology MCP" not in consent.text

            # Deny on POST also uses 200 + Refresh (Chromium form-action safe).
            deny_fields = dict(re.findall(r'name="(request_id|csrf)" value="([^"]+)"', consent.text))
            deny_fields["decision"] = "deny"
            denied = public_w.post("/oauth/authorize", data=deny_fields, headers={"Origin": BASE}, follow_redirects=False)
            assert denied.status_code == 200
            assert denied.headers["refresh"].startswith("0;url=" + GEMINI_REDIRECT + "?")
            assert "form-action 'self';" in denied.headers["content-security-policy"]
            deny_q = parse_qs(urlsplit(denied.headers["refresh"].removeprefix("0;url=")).query)
            assert deny_q["error"] == ["access_denied"] and deny_q["iss"] == [BASE]
    finally:
        oauth_w.store.close()


def test_v0111_server_info_name_is_preserved_and_oauth_pages_use_ck_mcp(gemini_apps):
    """L-01: Technical serverInfo.name stays 'Synology MCP' while OAuth consent/redirect pages show 'CK MCP'."""
    lan, public, _, _ = gemini_apps
    lan_init = rpc_response(lan.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                         "clientInfo": {"name": "lan-test", "version": "1"}}},
        headers={"Accept": "application/json, text/event-stream"},
    ))
    assert lan_init["result"]["serverInfo"]["name"] == "Synology MCP"

    code = authorize_code(public)
    tok = public.post("/oauth/token", data={
        "grant_type": "authorization_code", "client_id": GEMINI_CLIENT_ID,
        "code": code, "redirect_uri": GEMINI_REDIRECT,
        "code_verifier": VERIFIER, "resource": BASE + "/mcp",
    }).json()
    ext_init = rpc_response(public.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                         "clientInfo": {"name": "gemini-test", "version": "1"}}},
        headers={"Accept": "application/json, text/event-stream",
                 "Authorization": "Bearer " + tok["access_token"]},
    ))
    assert ext_init["result"]["serverInfo"]["name"] == "Synology MCP"
