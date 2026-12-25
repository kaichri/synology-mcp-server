import asyncio
import base64
from contextlib import ExitStack
from dataclasses import replace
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

from listeners import OAUTH_ONLY, ExternalAuthorization, WRITE_TOOLS, create_apps, required_scope
from oauth_config import OAuthConfig
from oauth_server import COOKIE, OAuthService
from oauth_store import digest
from server import mcp

BASE = "https://mcp.example.com"
CLIENT = "https://chatgpt.com/oauth/client.json"
REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
CLAUDE = "https://claude.ai/oauth/mcp-oauth-client-metadata"
CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback"
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
PASSWORD = "test-only-password-with-enough-length"
VERIFIER = "a" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
META = {"client_id": CLIENT, "redirect_uris": [REDIRECT],
        "grant_types": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_method": "private_key_jwt"}
CLAUDE_META = {
    "client_id": CLAUDE, "client_name": "Claude", "client_uri": "https://claude.ai",
    "redirect_uris": [CLAUDE_CALLBACK], "response_types": ["code"],
    "grant_types": ["authorization_code", "refresh_token", JWT_BEARER],
    "token_endpoint_auth_method": "none",
}


def mock_cimd(monkeypatch, handler):
    real_client = httpx.Client
    monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(
        transport=httpx.MockTransport(handler), **kwargs))


@pytest.fixture
def claude_cimd(monkeypatch):
    requested = []

    def response(request):
        requested.append(str(request.url))
        assert str(request.url) == CLAUDE
        assert request.headers["accept"] == "application/json"
        return httpx.Response(200, json=CLAUDE_META)

    mock_cimd(monkeypatch, response)
    return requested


@pytest.fixture(scope="session")
def password_hash():
    return PasswordHasher().hash(PASSWORD)


@pytest.fixture
def config(tmp_path, password_hash):
    return OAuthConfig(BASE, "owner", password_hash,
                       database=str(tmp_path / "oauth.sqlite3"), legacy_token="test-only-legacy-token")


@pytest.fixture
def apps(config):
    lan, external, oauth = create_apps(mcp, config)
    oauth.store.cache_client(CLIENT, META)
    with ExitStack() as stack:
        lan_client = stack.enter_context(TestClient(lan, base_url="http://192.168.1.50:8000"))
        public_client = stack.enter_context(TestClient(external, base_url=BASE))
        yield lan_client, public_client, oauth
    oauth.store.close()


def auth_params(**changes):
    params = {"client_id": CLIENT, "redirect_uri": REDIRECT, "response_type": "code",
              "state": "a-random-client-state", "scope": "mcp:read offline_access", "resource": BASE + "/mcp",
              "code_challenge": CHALLENGE, "code_challenge_method": "S256"}
    params.update(changes)
    return params


def post_redirect_target(response):
    assert response.status_code == 200, response.text
    refresh = response.headers.get("refresh", "")
    assert refresh.startswith("0;url="), response.headers
    assert "form-action 'self';" in response.headers["content-security-policy"]
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"
    return refresh.removeprefix("0;url=")


def authorize(public, **changes):
    response = public.get("/oauth/authorize", params=auth_params(**changes), follow_redirects=False)
    assert response.status_code == 200, response.text
    fields = dict(re.findall(r'name="(request_id|csrf)" value="([^"]+)"', response.text))
    fields.update(username="owner", password=PASSWORD, decision="allow")
    if "offline_access" in auth_params(**changes)["scope"].split():
        fields["offline_access"] = "1"
    response = public.post("/oauth/authorize", data=fields, headers={"Origin": BASE}, follow_redirects=False)
    callback = urlsplit(post_redirect_target(response))
    assert callback._replace(query="").geturl() == auth_params(**changes)["redirect_uri"]
    query = parse_qs(callback.query)
    assert query["state"] == ["a-random-client-state"]
    assert query["iss"] == [BASE]
    return query["code"][0]


def exchange(public, code, **changes):
    data = {"grant_type": "authorization_code", "client_id": CLIENT,
            "code": code, "redirect_uri": REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp"}
    data.update(changes)
    return public.post("/oauth/token", data=data)


@pytest.mark.parametrize("client_id, callback, host", [
    (CLIENT, REDIRECT, "chatgpt.com"),
    (CLAUDE, CLAUDE_CALLBACK, "claude.ai"),
])
def test_login_referrer_policy_preserves_origin_and_rejects_null(apps, claude_cimd, client_id, callback, host):
    _, public, _ = apps
    response = public.get("/oauth/authorize", params=auth_params(client_id=client_id, redirect_uri=callback))
    assert response.status_code == 200
    assert response.headers["referrer-policy"] == "strict-origin"
    assert "form-action 'self';" in response.headers["content-security-policy"]
    assert f"<strong>{host}</strong>" in response.text
    fields = dict(re.findall(r'name="(request_id|csrf)" value="([^"]+)"', response.text))
    fields.update(username="owner", password=PASSWORD, decision="allow")
    rejected = public.post("/oauth/authorize", data=fields, headers={"Origin": "null"})
    assert rejected.status_code == 403
    assert rejected.json()["error"] == "invalid_request"
    accepted = public.post("/oauth/authorize", data=fields, headers={"Origin": BASE}, follow_redirects=False)
    target = post_redirect_target(accepted)
    assert urlsplit(target).hostname == host
    assert f"<strong>{host}</strong>" in accepted.text


def tokens(public, **changes):
    response = exchange(public, authorize(public, **changes))
    assert response.status_code == 200, response.text
    return response.json()


def rpc_response(response):
    assert response.status_code == 200, response.text
    if response.headers["content-type"].startswith("application/json"):
        return response.json()
    return json.loads(next(line[6:] for line in response.text.splitlines() if line.startswith("data: ")))


def initialize(client, token=None, **headers):
    request_headers = {"Accept": "application/json, text/event-stream", **headers}
    if token:
        request_headers["Authorization"] = "Bearer " + token
    response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                        "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                                   "clientInfo": {"name": "regression-tests", "version": "1"}}},
                           headers=request_headers)
    return response


def tools_list(client, token=None):
    response = initialize(client, token)
    assert "result" in rpc_response(response)
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25",
               "Mcp-Session-Id": response.headers["mcp-session-id"]}
    if token:
        headers["Authorization"] = "Bearer " + token
    assert client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers).status_code == 202
    result = rpc_response(client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers))
    return result["result"]["tools"], headers


@pytest.mark.parametrize("listener", ["lan", "external"])
def test_all_exposed_tools_have_explicit_boolean_annotations(apps, listener):
    lan, public, _ = apps
    client = lan if listener == "lan" else public
    tools, _ = tools_list(client, None if listener == "lan" else "test-only-legacy-token")
    assert tools
    for tool in tools:
        hints = tool["annotations"]
        for name in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
            assert name in hints and type(hints[name]) is bool, (tool["name"], name)
        is_write = tool["name"] in WRITE_TOOLS
        assert hints["readOnlyHint"] is (not is_write)
        assert hints["destructiveHint"] is (tool["name"] in {"openclaw_cron_remove", "openrouter_update"})
        assert hints["idempotentHint"] is (not is_write)
        assert hints["openWorldHint"] is (tool["name"] not in {
            "current_time",
            "worker_execute",
            "worker_status",
            "worker_providers_list",
            "worker_config_get",
            "worker_usage_get",
            "worker_history",
            "worker_provider_update",
            "worker_config_update",
            "openclaw_resources_list",
            "openclaw_resource_get",
            "openclaw_resource_update",
        })


def test_lan_without_auth_and_external_requires_auth(apps):
    lan, public, _ = apps
    assert "result" in rpc_response(initialize(lan))
    response = initialize(public)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == (
        f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource"')
    assert "scope=" not in response.headers["www-authenticate"]
    assert "result" in rpc_response(initialize(lan))


@pytest.mark.parametrize("token", ["wrong", "test-only-legacy-token"])
def test_legacy_bearer(apps, token):
    _, public, _ = apps
    response = initialize(public, token)
    assert response.status_code == (200 if token == "test-only-legacy-token" else 401)


def test_legacy_disabled_when_empty(config):
    _, app, oauth = create_apps(mcp, replace(config, legacy_token=""))
    with TestClient(app, base_url=BASE) as client:
        assert initialize(client, "test-only-legacy-token").status_code == 401
    oauth.store.close()


@pytest.mark.parametrize("headers", [
    {"Host": "localhost:8001"}, {"Host": "127.0.0.1:8001"},
    {"Host": "192.168.1.50:8000"},
    {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "192.168.1.2", "X-Forwarded-Host": "localhost"},
])
def test_headers_never_bypass_auth(apps, headers):
    assert initialize(apps[1], **headers).status_code == 401


def test_metadata(apps):
    lan, public, _ = apps
    prm = public.get("/.well-known/oauth-protected-resource").json()
    asm = public.get("/.well-known/oauth-authorization-server").json()
    assert prm["resource"] == BASE + "/mcp"
    assert prm["authorization_servers"] == [BASE]
    assert prm["scopes_supported"] == ["mcp:read", "mcp:write"]
    assert asm["code_challenge_methods_supported"] == ["S256"]
    assert asm["token_endpoint_auth_methods_supported"] == ["none"]
    assert asm["client_id_metadata_document_supported"] is True
    assert asm["authorization_response_iss_parameter_supported"] is True
    assert asm["issuer"] == BASE
    assert asm["authorization_endpoint"] == BASE + "/oauth/authorize"
    assert asm["token_endpoint"] == BASE + "/oauth/token"
    assert asm["revocation_endpoint"] == BASE + "/oauth/revoke"
    assert asm["response_types_supported"] == ["code"]
    assert asm["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert asm["scopes_supported"] == ["mcp:read", "mcp:write", "offline_access"]
    assert asm["revocation_endpoint_auth_methods_supported"] == ["none"]
    assert "offline_access" in asm["scopes_supported"]
    assert "registration_endpoint" not in asm
    assert public.get("/.well-known/oauth-protected-resource/mcp").json() == prm
    assert lan.get("/.well-known/oauth-protected-resource").status_code == 404
    for metadata in [prm, asm]:
        for match in re.findall(r'https?://[^" ]+', json.dumps(metadata)):
            assert match.startswith(BASE)
    assert public.get("/.well-known/oauth-authorization-server", headers={"Host": "evil.invalid", "X-Forwarded-Proto": "http"}).json() == asm


def test_full_oauth_flow_identical_tools_and_call(apps):
    lan, public, _ = apps
    token = tokens(public, scope="mcp:read mcp:admin:read mcp:admin:write offline_access")["access_token"]
    lan_tools, lan_headers = tools_list(lan)
    public_tools, public_headers = tools_list(public, token)
    for tool in lan_tools:
        assert tool["_meta"]["securitySchemes"] == [{"type": "noauth"}]
        assert tool["securitySchemes"] == tool["_meta"]["securitySchemes"]
    for tool in public_tools:
        expected_scope = required_scope(tool["name"])
        assert tool["_meta"]["securitySchemes"] == [{"type": "oauth2", "scopes": [expected_scope]}]
        assert tool["securitySchemes"] == tool["_meta"]["securitySchemes"]
    visible = [t for t in public_tools if t["name"] not in OAUTH_ONLY]
    assert [{k: v for k, v in t.items() if k not in ("_meta", "securitySchemes")} for t in lan_tools] == [
        {k: v for k, v in t.items() if k not in ("_meta", "securitySchemes")} for t in visible]
    expected = json.loads(__import__('pathlib').Path("tests/tool_schemas.json").read_text())
    actual = {t["name"]: {k: t.get(k) for k in ["inputSchema", "outputSchema"]} for t in public_tools}
    assert actual == expected
    for tool in lan_tools:
        is_write = tool["name"] in WRITE_TOOLS
        assert tool["annotations"]["readOnlyHint"] is (not is_write)
        assert tool["annotations"]["destructiveHint"] is (tool["name"] in {"openclaw_cron_remove", "openrouter_update"})
        assert tool["annotations"]["idempotentHint"] is (not is_write)
    for client, headers in [(lan, lan_headers), (public, public_headers)]:
        result = rpc_response(client.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                                       "params": {"name": "current_time", "arguments": {}}}, headers=headers))
        assert "text" in result["result"]["content"][0]
    public_headers.pop("Authorization")
    assert public.post("/mcp", json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"}, headers=public_headers).status_code == 401


def test_admin_scopes_are_operator_only_and_require_the_base_read_scope(apps):
    _, public, _ = apps
    page = public.get("/oauth/authorize", params=auth_params(
        scope="mcp:read mcp:admin:read mcp:admin:write offline_access"))
    assert page.status_code == 200
    assert "Worker-Administration lesen" in page.text and "Worker-Administration ändern" in page.text
    issued = tokens(public, scope="mcp:read mcp:admin:read mcp:admin:write offline_access")
    assert set(issued["scope"].split()) == {"mcp:read", "mcp:admin:read", "mcp:admin:write", "offline_access"}
    for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server"):
        metadata = public.get(path).json()
        assert "mcp:admin:read" not in metadata["scopes_supported"]
        assert "mcp:admin:write" not in metadata["scopes_supported"]
    response = public.get("/oauth/authorize", params=auth_params(scope="mcp:admin:read"), follow_redirects=False)
    assert response.status_code in (302, 400)
    if response.status_code == 302:
        assert parse_qs(urlsplit(response.headers["location"]).query)["error"] == ["invalid_scope"]


@pytest.mark.parametrize("changes", [
    {"code_challenge_method": "plain"}, {"code_challenge_method": ""}, {"code_challenge": ""},
    {"state": ""}, {"resource": "https://other.invalid/mcp"}, {"scope": "admin"},
])
@pytest.mark.parametrize("client_id, callback", [(CLIENT, REDIRECT), (CLAUDE, CLAUDE_CALLBACK)])
def test_bad_authorization(apps, claude_cimd, changes, client_id, callback):
    params = auth_params(client_id=client_id, redirect_uri=callback, **changes)
    response = apps[1].get("/oauth/authorize", params=params, follow_redirects=False)
    assert response.status_code in (302, 400)
    if response.status_code == 302:
        query = parse_qs(urlsplit(response.headers["location"]).query)
        assert "error" in query and query["iss"] == [BASE]


@pytest.mark.parametrize("client_id, callback", [
    (CLIENT, CLAUDE_CALLBACK), (CLAUDE, REDIRECT),
    (CLAUDE, CLAUDE_CALLBACK + "?x=1"), (CLAUDE, CLAUDE_CALLBACK + "#"),
    (CLAUDE, CLAUDE_CALLBACK.replace("claude.ai", "claude.ai:443")),
    (CLAUDE, CLAUDE_CALLBACK.replace("claude.ai", "claude.ai.example.invalid")),
])
def test_reject_cross_provider_and_inexact_callbacks(apps, claude_cimd, client_id, callback):
    response = apps[1].get("/oauth/authorize", follow_redirects=False,
                           params=auth_params(client_id=client_id, redirect_uri=callback))
    assert response.status_code == 400
    assert "location" not in response.headers


def test_bad_redirect_no_open_redirect(apps):
    response = apps[1].get("/oauth/authorize", params=auth_params(redirect_uri="https://evil.invalid/cb"), follow_redirects=False)
    assert response.status_code == 400
    assert "location" not in response.headers


@pytest.mark.parametrize("changes", [
    {"code_verifier": "b" * 64}, {"code_verifier": ""}, {"redirect_uri": REDIRECT + "/wrong"},
    {"resource": "https://other.invalid/mcp"}, {"resource": ""}, {"client_id": "unknown"},
])
def test_bad_exchange(apps, changes):
    public = apps[1]
    response = exchange(public, authorize(public), **changes)
    assert response.status_code in (400, 401)
    assert "access_token" not in response.json()


def test_code_one_use_and_replay_revokes_tokens(apps):
    _, public, _ = apps
    code = authorize(public)
    token = exchange(public, code).json()["access_token"]
    assert exchange(public, code).status_code == 400
    assert initialize(public, token).status_code == 401


def test_code_expiration(apps):
    _, public, oauth = apps
    code = authorize(public)
    oauth.store.execute("UPDATE codes SET expires=0 WHERE hash=?", (digest(code),))
    assert exchange(public, code).status_code == 400


@pytest.mark.parametrize("changes", [
    {"exp": 1}, {"iss": "https://wrong.invalid"}, {"aud": "https://wrong.invalid/mcp"},
])
def test_invalid_jwt_claims(apps, changes):
    _, public, oauth = apps
    token = tokens(public)["access_token"]
    claims = jwt.decode(token, oauth.store.public_key, algorithms=["RS256"], audience=BASE + "/mcp")
    claims.update(changes)
    signed = jwt.encode(claims, oauth.store.private_key, algorithm="RS256")
    response = initialize(public, signed)
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]


def test_bad_signature_and_unknown_token(apps):
    _, public, oauth = apps
    token = tokens(public)["access_token"]
    claims = jwt.decode(token, oauth.store.public_key, algorithms=["RS256"], audience=BASE + "/mcp")
    assert initialize(public, jwt.encode(claims, "wrong-test-key-that-is-at-least-32-bytes", algorithm="HS256")).status_code == 401
    claims["jti"] = "unissued"
    assert initialize(public, jwt.encode(claims, oauth.store.private_key, algorithm="RS256")).status_code == 401


def test_missing_scope(apps):
    response = initialize(apps[1], tokens(apps[1], scope="mcp:write")["access_token"])
    assert response.status_code == 403
    assert 'error="insufficient_scope"' in response.headers["www-authenticate"]
    assert 'scope="mcp:read"' in response.headers["www-authenticate"]


def refresh(public, token, **changes):
    form = {"grant_type": "refresh_token", "client_id": CLIENT, "refresh_token": token, "resource": BASE + "/mcp"}
    form.update(changes)
    return public.post("/oauth/token", data=form)


def test_refresh_rotation_replay_and_revocation(apps):
    _, public, _ = apps
    old = tokens(public)
    response = refresh(public, old["refresh_token"])
    assert response.status_code == 200, response.text
    new = response.json()
    assert new["refresh_token"] != old["refresh_token"]
    assert initialize(public, new["access_token"]).status_code == 200
    assert refresh(public, old["refresh_token"]).status_code == 400
    assert refresh(public, new["refresh_token"]).status_code == 400
    assert initialize(public, new["access_token"]).status_code == 401


def test_claude_oauth_and_mcp_flow(apps, claude_cimd):
    _, public, oauth = apps
    discovery = initialize(public)
    assert discovery.status_code == 401
    assert f'resource_metadata="{BASE}/.well-known/oauth-protected-resource"' in discovery.headers["www-authenticate"]
    assert "scope=" not in discovery.headers["www-authenticate"]
    resource = public.get("/.well-known/oauth-protected-resource").json()
    assert resource["resource"] == BASE + "/mcp"
    assert resource["authorization_servers"] == [BASE]
    metadata = public.get("/.well-known/oauth-authorization-server").json()
    assert metadata["client_id_metadata_document_supported"] is True
    assert metadata["token_endpoint_auth_methods_supported"] == ["none"]
    assert "offline_access" in metadata["scopes_supported"]
    assert "registration_endpoint" not in metadata

    chatgpt = tokens(public)
    bindings = {"client_id": CLAUDE, "redirect_uri": CLAUDE_CALLBACK}
    code = authorize(public, **bindings)
    assert exchange(public, code).json()["error"] == "invalid_grant"
    for changed in ({"code_verifier": "b" * 64}, {"redirect_uri": REDIRECT},
                    {"resource": "https://other.invalid/mcp"}):
        assert exchange(public, code, **(bindings | changed)).status_code == 400
    response = exchange(public, code, **bindings)
    assert response.status_code == 200, response.text
    issued = response.json()
    claims = oauth.verify_access(issued["access_token"])
    assert claims["client_id"] == CLAUDE
    assert claims["aud"] == BASE + "/mcp"
    assert claims["scope"] == "mcp:read offline_access"

    assert refresh(public, issued["refresh_token"]).json()["error"] == "invalid_grant"
    assert refresh(public, issued["refresh_token"], client_id=CLAUDE, scope="mcp:write").status_code == 400
    assert refresh(public, issued["refresh_token"], client_id=CLAUDE, resource="wrong").status_code == 400
    response = refresh(public, issued["refresh_token"], client_id=CLAUDE)
    assert response.status_code == 200, response.text
    renewed = response.json()
    assert renewed["refresh_token"] != issued["refresh_token"]
    tools, headers = tools_list(public, renewed["access_token"])
    chatgpt_tools, _ = tools_list(public, chatgpt["access_token"])
    assert tools == chatgpt_tools
    assert "current_time" in {tool["name"] for tool in tools}
    result = rpc_response(public.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "current_time", "arguments": {}},
    }))
    assert "text" in result["result"]["content"][0]

    assert refresh(public, issued["refresh_token"], client_id=CLAUDE).json()["error"] == "invalid_grant"
    assert initialize(public, renewed["access_token"]).status_code == 401
    code = authorize(public, **bindings)
    fresh = exchange(public, code, **bindings).json()
    assert public.post("/oauth/revoke", data={"client_id": CLAUDE, "token": fresh["refresh_token"]}).status_code == 200
    assert initialize(public, fresh["access_token"]).status_code == 401
    assert initialize(public, chatgpt["access_token"]).status_code == 200
    assert claude_cimd == [CLAUDE]

    # Claude publishes an additional grant that CK MCP does not implement.
    unsupported = public.post("/oauth/token", data={"client_id": CLAUDE, "grant_type": JWT_BEARER})
    assert unsupported.json()["error"] == "unsupported_grant_type"


def call(public, headers, name="worker_execute", **changes):
    message = {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": name, "arguments": {}}}
    return public.post("/mcp", headers=headers, json=message | changes)


def test_claude_write_call_asks_for_consent_with_403(apps, claude_cimd, monkeypatch):
    for name in ("WORKER_MCP_URL", "WORKER_MCP_TOKEN_FILE"):
        monkeypatch.delenv(name, raising=False)
    _, public, oauth = apps
    bindings = {"client_id": CLAUDE, "redirect_uri": CLAUDE_CALLBACK}

    def issue(**changes):
        return exchange(public, authorize(public, **bindings, **changes), **bindings).json()

    issued = issue()
    _, headers = tools_list(public, issued["access_token"])
    for name in sorted(name for name in WRITE_TOOLS if required_scope(name) == "mcp:write"):
        response = call(public, headers, name)
        assert response.status_code == 403, name
        challenge = response.headers["www-authenticate"]
        assert 'error="insufficient_scope"' in challenge
        assert 'scope="mcp:read mcp:write"' in challenge
        assert BASE + "/.well-known/oauth-protected-resource" in challenge
        assert response.headers["cache-control"] == "no-store"
        assert response.json()["id"] == 9 and response.json()["result"]["isError"] is True

    # The refusal changes neither the grant nor the session, and a refresh cannot widen it.
    assert rpc_response(call(public, headers, "current_time"))["result"]["isError"] is False
    assert refresh(public, issued["refresh_token"], client_id=CLAUDE,
                   scope="mcp:read mcp:write offline_access").status_code == 400
    # Admin scopes are never offered to a normal connector.
    for name in ("worker_providers_list", "worker_config_update"):
        result = rpc_response(call(public, headers, name))["result"]
        assert result["isError"] is True and "mcp:admin" in result["content"][0]["text"]

    # The owner approves the wider grant. The same session then reaches the tool.
    consent = public.get("/oauth/authorize", params=auth_params(
        scope="mcp:read mcp:write offline_access", **bindings))
    assert "Worker-Aufträge" in consent.text
    widened = issue(scope="mcp:read mcp:write offline_access")
    assert oauth.verify_access(widened["access_token"])["scope"] == "mcp:read mcp:write offline_access"
    allowed = call(public, headers | {"Authorization": "Bearer " + widened["access_token"]})
    assert allowed.status_code == 200 and "scope is required" not in allowed.text


@pytest.mark.parametrize("size, found", [(1 << 10, True), (3 << 19, False)])
def test_step_up_replays_the_chunked_body_unchanged(size, found):
    data = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                       "params": {"name": "worker_execute", "arguments": {"task": "x" * size}}}).encode()
    parts = [data[i:i + 65536] for i in range(0, len(data), 65536)]
    events = [{"type": "http.request", "body": part, "more_body": i < len(parts) - 1}
              for i, part in enumerate(parts)] + [{"type": "http.disconnect"}]
    expected, source = list(events), iter(events)

    async def receive():
        return next(source)

    async def run():
        message, replay = await ExternalAuthorization(None, None).peek_message(receive)
        return message, [await replay() for _ in expected]

    message, replayed = asyncio.run(run())
    assert (message is not None) is found
    assert replayed == expected


def test_step_up_ignores_an_id_that_cannot_be_answered():
    async def receive():
        return {"type": "http.request", "more_body": False, "body":
                b'{"jsonrpc":"2.0","id":"\\ud800","method":"tools/call","params":{"name":"worker_execute"}}'}

    assert asyncio.run(ExternalAuthorization(None, None).peek_message(receive))[0] is None


def test_claude_step_up_leaves_other_messages_and_clients_alone(apps, claude_cimd):
    _, public, _ = apps
    bindings = {"client_id": CLAUDE, "redirect_uri": CLAUDE_CALLBACK}
    token = exchange(public, authorize(public, **bindings), **bindings).json()["access_token"]
    _, headers = tools_list(public, token)
    large_read = call(public, headers, params={"name": "current_time", "arguments": {"unused": "x" * 200000}})
    assert large_read.status_code == 200
    for body in (b"{", b"[]", b"null", b"[" * 100000, b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}',
                 b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":["worker_execute"]}}',
                 b'{"jsonrpc":"2.0","id":true,"method":"tools/call","params":{"name":"worker_execute"}}'):
        response = public.post("/mcp", headers=headers | {"Content-Type": "application/json"}, content=body)
        assert response.status_code != 403 and response.status_code < 500, body[:60]

    _, headers = tools_list(public, tokens(public)["access_token"])
    result = rpc_response(call(public, headers))["result"]
    assert result["content"][0]["text"] == "mcp:write scope is required"
    assert 'scope="mcp:write"' in result["_meta"]["mcp/www_authenticate"][0]


@pytest.mark.parametrize("changes", [{"resource": "wrong"}, {"scope": "mcp:write"}, {"scope": "mcp:admin:read"},
                                     {"client_id": "unknown"}])
def test_refresh_rejects_changes(apps, changes):
    public = apps[1]
    old = tokens(public)
    assert refresh(public, old["refresh_token"], **changes).status_code in (400, 401)


def test_admin_scopes_survive_refresh_without_expansion(apps):
    _, public, _ = apps
    old = tokens(public, scope="mcp:read mcp:admin:read offline_access")
    response = refresh(public, old["refresh_token"])
    assert response.status_code == 200, response.text
    new = response.json()
    assert set(new["scope"].split()) == {"mcp:read", "mcp:admin:read", "offline_access"}
    assert refresh(public, new["refresh_token"], scope="mcp:admin:write").status_code == 400


def test_refresh_expiry_and_invalid(apps):
    _, public, oauth = apps
    old = tokens(public)
    oauth.store.execute("UPDATE tokens SET refresh_expires=0")
    assert refresh(public, old["refresh_token"]).status_code == 400
    assert refresh(public, "invalid").status_code == 400


@pytest.mark.parametrize("kind", ["access_token", "refresh_token"])
def test_revoke(apps, kind):
    _, public, _ = apps
    old = tokens(public)
    assert public.post("/oauth/revoke", data={"client_id": CLIENT, "token": old[kind]}).status_code == 200
    assert initialize(public, old["access_token"]).status_code == 401
    assert refresh(public, old["refresh_token"]).status_code == 400
    assert initialize(public, "test-only-legacy-token").status_code == 200


def test_no_refresh_without_offline_access(apps):
    assert "refresh_token" not in tokens(apps[1], scope="mcp:read")


def test_csrf_password_and_consent(apps):
    public = apps[1]
    response = public.get("/oauth/authorize", params=auth_params())
    assert "Secure" in response.headers["set-cookie"] and "HttpOnly" in response.headers["set-cookie"]
    fields = dict(re.findall(r'name="(request_id|csrf)" value="([^"]+)"', response.text))
    fields.update(username="owner", password=PASSWORD, decision="allow")
    assert public.post("/oauth/authorize", data=fields, headers={"Origin": "https://evil.invalid"}).status_code == 403
    bad = dict(fields, csrf="wrong")
    assert public.post("/oauth/authorize", data=bad, headers={"Origin": BASE}).status_code == 403
    bad = dict(fields, password="wrong")
    assert public.post("/oauth/authorize", data=bad, headers={"Origin": BASE}).status_code == 403
    assert public.post("/oauth/authorize", data=fields, headers={"Origin": BASE}).status_code == 403


def test_denied_consent(apps):
    public = apps[1]
    response = public.get("/oauth/authorize", params=auth_params())
    fields = dict(re.findall(r'name="(request_id|csrf)" value="([^"]+)"', response.text))
    fields["decision"] = "deny"
    response = public.post("/oauth/authorize", data=fields, headers={"Origin": BASE}, follow_redirects=False)
    params = parse_qs(urlsplit(post_redirect_target(response)).query)
    assert params["error"] == ["access_denied"] and params["iss"] == [BASE]


def test_post_redirect_page_rejects_crlf(apps):
    _, _, oauth = apps
    for bad in ("https://chatgpt.com/cb\r\nX-Injected: 1", "https://chatgpt.com/cb\nX-Injected: 1"):
        resp = oauth._post_redirect_page(bad)
        assert resp.status_code == 500
        assert "refresh" not in resp.headers


def test_persistence_and_credentials_hashed(apps, config):
    _, public, oauth = apps
    old = tokens(public)
    restarted = OAuthService(config)
    assert restarted.verify_access(old["access_token"])["sub"] == "owner"
    assert restarted.query_client(CLIENT).client_id == CLIENT
    row = restarted.store.one("SELECT * FROM tokens")
    assert row["refresh_hash"] == digest(old["refresh_token"])
    assert old["refresh_token"] not in str(dict(row))
    restarted.store.close()


def test_duplicate_parameters_and_wrong_content_type(apps):
    public = apps[1]
    assert public.post("/oauth/token", json={"grant_type": "authorization_code"}).status_code == 400
    assert public.post("/oauth/token", content="client_id=x&client_id=y", headers={"Content-Type": "application/x-www-form-urlencoded"}).status_code == 400
    assert public.get("/oauth/authorize", params=list(auth_params().items()) + [("resource", "wrong")]).status_code == 400


def test_login_rate_limit(apps):
    _, _, oauth = apps
    for _ in range(10):
        assert not oauth.store.limited("login", 10)
    assert oauth.store.limited("login", 10)


def test_cimd_validation_and_ssrf(config, monkeypatch):
    oauth = OAuthService(config)
    real_client = httpx.Client
    requested = []

    def transport(request):
        requested.append(str(request.url))
        return httpx.Response(200, json=META)

    monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(transport=httpx.MockTransport(transport), **kwargs))
    assert oauth.query_client(CLIENT).client_id == CLIENT
    for client_id in ["http://chatgpt.com/oauth/client.json", "https://127.0.0.1/oauth/client.json",
                      "https://chatgpt.com.evil.invalid/oauth/client.json", "https://chatgpt.com/oauth/client.json?x=1"]:
        assert oauth.query_client(client_id) is None
    assert requested == [CLIENT]
    oauth.store.execute("DELETE FROM clients")
    bad_meta = dict(META, client_id="wrong")
    monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json=bad_meta)), **kwargs))
    assert oauth.query_client(CLIENT) is None
    oauth.store.close()


def test_claude_cimd_cache_isolation_and_url_validation(apps, claude_cimd):
    oauth = apps[2]
    path = "/oauth/mcp-oauth-client-metadata"
    for invalid in (
        "http://claude.ai" + path, "https://claude.ai.example.invalid" + path,
        "https://127.0.0.1" + path, "https://claude.ai:443" + path,
        "https://claude.ai@other.invalid" + path, "https://claude.ai." + path,
        "https://claude.ai/api" + path, CLAUDE + "/confidential_client",
        CLAUDE + "?x=1", CLAUDE + "#", CLAUDE.replace("/oauth/", "/%6fauth/"),
    ):
        assert oauth.query_client(invalid) is None
    assert not claude_cimd
    for client_id, expected in ((CLAUDE, CLAUDE_META), (CLIENT, META), (CLAUDE, CLAUDE_META)):
        assert oauth.query_client(client_id).metadata == expected
    assert claude_cimd == [CLAUDE]


@pytest.mark.parametrize("changes", [
    {"client_id": CLIENT}, {"client_name": None}, {"redirect_uris": []},
    {"redirect_uris": [CLAUDE_CALLBACK, REDIRECT]}, {"redirect_uris": [CLAUDE_CALLBACK + "/"]},
    {"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_methods_supported": ["none"]},
    {"token_endpoint_auth_methods_supported": ["private_key_jwt"]},
    {"grant_types": ["refresh_token"]}, {"response_types": ["token"]},
])
def test_reject_manipulated_claude_metadata(apps, monkeypatch, changes):
    oauth = apps[2]
    mock_cimd(monkeypatch, lambda request: httpx.Response(200, json=CLAUDE_META | changes))
    assert oauth.query_client(CLAUDE) is None
    assert oauth.store.one("SELECT id FROM clients WHERE id=?", (CLAUDE,)) is None


@pytest.mark.parametrize("status", [302, 307])
def test_claude_cimd_redirect_is_never_followed(apps, monkeypatch, status):
    oauth = apps[2]
    oauth.store.cache_client(CLAUDE, CLAUDE_META)
    oauth.store.execute("UPDATE clients SET fetched=? WHERE id=?", (int(time.time()) - 3601, CLAUDE))
    calls = []

    def response(request):
        calls.append(str(request.url))
        return httpx.Response(status, headers={"Location": CLIENT}, json=CLAUDE_META)

    mock_cimd(monkeypatch, response)
    assert oauth.query_client(CLAUDE) is None
    assert calls == [CLAUDE]


@pytest.mark.parametrize("client_id", [
    "https://claude.ai/oauth/claude-code-client-metadata",  # Claude Code: loopback callbacks, unsupported
    "https://claude.com/oauth/mcp-oauth-client-metadata", "https://Claude.ai/oauth/mcp-oauth-client-metadata",
    "https://claude.ai/oauth/mcp-oauth-client-metadata/", "https://claude.ai\\@other.invalid/oauth/mcp-oauth-client-metadata",
    " " + CLAUDE, CLAUDE + " ", CLAUDE + "\n", "https://xn--claude-xx.ai/oauth/mcp-oauth-client-metadata",
    "https://claude.ai:8443/oauth/mcp-oauth-client-metadata", "https://www.claude.ai/oauth/mcp-oauth-client-metadata",
])
def test_claude_lookalike_client_ids_never_fetch(apps, claude_cimd, client_id):
    assert apps[2].query_client(client_id) is None
    assert not claude_cimd


@pytest.mark.parametrize("response", [
    lambda: httpx.Response(200, text=json.dumps(CLAUDE_META), headers={"Content-Type": "text/html"}),
    lambda: httpx.Response(200, content=b"{" + b" " * 70000 + b"}", headers={"Content-Type": "application/json"}),
    lambda: httpx.Response(404, json=CLAUDE_META),
    lambda: httpx.Response(200, content=b"not json", headers={"Content-Type": "application/json"}),
    lambda: httpx.Response(200, json=[CLAUDE_META]),
])
def test_claude_cimd_bad_responses_fail_closed(apps, monkeypatch, response):
    oauth = apps[2]
    mock_cimd(monkeypatch, lambda request: response())
    assert oauth.query_client(CLAUDE) is None
    assert oauth.store.one("SELECT id FROM clients WHERE id=?", (CLAUDE,)) is None


def test_claude_cimd_stale_cache_only_on_outage(apps, monkeypatch):
    oauth = apps[2]
    oauth.store.cache_client(CLAUDE, CLAUDE_META)
    oauth.store.execute("UPDATE clients SET fetched=? WHERE id=?", (int(time.time()) - 7200, CLAUDE))
    outage = {"mode": "503"}

    def response(request):
        if outage["mode"] == "503":
            return httpx.Response(503)
        raise httpx.ConnectError("offline", request=request)

    mock_cimd(monkeypatch, response)
    assert oauth.query_client(CLAUDE).metadata == CLAUDE_META
    outage["mode"] = "unreachable"
    assert oauth.query_client(CLAUDE).metadata == CLAUDE_META
    oauth.store.execute("UPDATE clients SET fetched=? WHERE id=?", (int(time.time()) - 90000, CLAUDE))
    assert oauth.query_client(CLAUDE) is None


def test_claude_and_chatgpt_credentials_are_not_interchangeable(apps, claude_cimd):
    _, public, oauth = apps
    chatgpt = tokens(public)
    bindings = {"client_id": CLAUDE, "redirect_uri": CLAUDE_CALLBACK}
    claude = exchange(public, authorize(public, **bindings), **bindings).json()
    # Neither client can refresh with the other's refresh token.
    assert refresh(public, chatgpt["refresh_token"], client_id=CLAUDE).json()["error"] == "invalid_grant"
    assert refresh(public, claude["refresh_token"], client_id=CLIENT).json()["error"] == "invalid_grant"
    # Revocation under the wrong client ID is a silent no-op.
    for token in (claude["refresh_token"], claude["access_token"]):
        assert public.post("/oauth/revoke", data={"client_id": CLIENT, "token": token}).status_code == 200
    assert initialize(public, claude["access_token"]).status_code == 200
    # Claude may omit resource on refresh or narrow the scope; it can never widen it.
    narrowed = public.post("/oauth/token", data={"grant_type": "refresh_token", "client_id": CLAUDE,
                                                 "refresh_token": claude["refresh_token"], "scope": "mcp:read"})
    assert narrowed.status_code == 200, narrowed.text
    assert oauth.verify_access(narrowed.json()["access_token"])["scope"] == "mcp:read"
    assert initialize(public, chatgpt["access_token"]).status_code == 200


def test_lan_legacy_protocol_compatibility(apps):
    lan = apps[0]
    response = initialize(lan)
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
               "Mcp-Session-Id": response.headers["mcp-session-id"]}
    assert lan.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers).status_code == 202
    assert "result" in rpc_response(lan.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers))


def test_external_legacy_protocol_compatibility(apps):
    public = apps[1]
    response = initialize(public, "test-only-legacy-token")
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
               "Mcp-Session-Id": response.headers["mcp-session-id"], "Authorization": "Bearer test-only-legacy-token"}
    assert public.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers).status_code == 202
    assert "result" in rpc_response(public.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers))


def test_lan_session_not_accepted_on_external(apps):
    lan, public, _ = apps
    token = tokens(public)["access_token"]
    response = initialize(lan)
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25",
               "Mcp-Session-Id": response.headers["mcp-session-id"], "Authorization": "Bearer " + token}
    assert public.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers).status_code == 404


@pytest.mark.parametrize("method", ["GET", "DELETE", "OPTIONS", "POST"])
def test_every_external_method_requires_header(apps, method):
    response = apps[1].request(method, "/mcp?access_token=test-only-legacy-token")
    assert response.status_code == 401


def test_parallel_code_exchange(apps):
    from concurrent.futures import ThreadPoolExecutor
    public = apps[1]
    code = authorize(public)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: exchange(public, code), range(2)))
    assert sorted(r.status_code for r in results) == [200, 400]


def test_parallel_refresh_replay_revokes_family(apps):
    from concurrent.futures import ThreadPoolExecutor
    public = apps[1]
    old = tokens(public)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: refresh(public, old["refresh_token"]), range(2)))
    assert sorted(r.status_code for r in results) == [200, 400]
    new = next(r.json() for r in results if r.status_code == 200)
    assert initialize(public, new["access_token"]).status_code == 401


@pytest.mark.parametrize("base", ["http://mcp.example.com", "https://localhost", "https://127.0.0.1",
                                  "https://192.168.1.50", "https://example.local", "https://example.org/mcp",
                                  "https://user:pass@example.org", "https://example.org?x=1"])
def test_reject_bad_public_base(config, base):
    with pytest.raises(ValueError):
        replace(config, public_base_url=base)


@pytest.mark.parametrize("changes", [
    {"redirect_uris": ["https://evil.invalid/cb"]}, {"redirect_uris": [REDIRECT + "*"]},
    {"redirect_uris": ["http://chatgpt.com/cb"]}, {"redirect_uris": []},
    {"token_endpoint_auth_methods_supported": ["private_key_jwt"]}, {"grant_types": None},
])
def test_reject_bad_cimd(config, monkeypatch, changes):
    oauth = OAuthService(config)
    real_client = httpx.Client
    metadata = dict(META, **changes)
    monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json=metadata)), **kwargs))
    assert oauth.query_client(CLIENT) is None
    oauth.store.close()


def test_cimd_extra_advertised_grant_does_not_block_refresh(apps, monkeypatch):
    _, public, oauth = apps
    issued = tokens(public)
    oauth.store.execute("DELETE FROM clients WHERE id=?", (CLIENT,))
    extra_grant = "urn:ietf:params:oauth:grant-type:jwt-bearer"
    metadata = dict(META, grant_types=[*META["grant_types"], extra_grant])
    real_client = httpx.Client
    monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json=metadata)), **kwargs))
    assert refresh(public, issued["refresh_token"]).status_code == 200
    response = public.post("/oauth/token", data={"client_id": CLIENT, "grant_type": extra_grant})
    assert response.status_code == 400
    assert response.json()["error"] == "unsupported_grant_type"


@pytest.mark.parametrize("status", [302, 404])
def test_cimd_no_redirects_or_error_fallback(config, monkeypatch, status):
    oauth = OAuthService(config)
    real_client = httpx.Client
    calls = []
    def response(req):
        calls.append(str(req.url))
        return httpx.Response(status, headers={"Location": "http://127.0.0.1/secret"}, json=META)
    monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(
        transport=httpx.MockTransport(response), **kwargs))
    assert oauth.query_client(CLIENT) is None
    assert calls == [CLIENT]
    oauth.store.close()


def test_two_year_defaults_and_env(config, monkeypatch):
    assert config.access_seconds == 3600
    assert config.refresh_seconds == 730 * 24 * 3600
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", BASE)
    monkeypatch.setenv("MCP_OAUTH_USERNAME", config.username)
    monkeypatch.setenv("MCP_OAUTH_PASSWORD_HASH", config.password_hash)
    for name in ("MCP_ACCESS_TOKEN_SECONDS", "MCP_REFRESH_TOKEN_SECONDS",
                 "MCP_OAUTH_USERNAME_FILE", "MCP_OAUTH_PASSWORD_HASH_FILE"):
        monkeypatch.delenv(name, raising=False)
    loaded = OAuthConfig.from_env()
    assert loaded.access_seconds == 3600
    assert loaded.refresh_seconds == 63072000
    with pytest.raises(ValueError):
        replace(config, refresh_seconds=63072001)


def advance_oauth_clock(monkeypatch, timestamp):
    from datetime import datetime, timezone
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.fromtimestamp(timestamp, tz or timezone.utc)
    monkeypatch.setattr("oauth_server.time.time", lambda: timestamp)
    monkeypatch.setattr("jwt.api_jwt.datetime", Clock)


@pytest.mark.parametrize("resource", [None, BASE + "/mcp"])
def test_refresh_after_access_expiry_preserves_binding_and_deadline(apps, monkeypatch, resource):
    _, public, oauth = apps
    old = tokens(public)
    row = oauth.store.one("SELECT * FROM tokens WHERE refresh_hash=?", (digest(old["refresh_token"]),))
    assert old["expires_in"] == 3600
    # Access and refresh expiry are stamped by consecutive time.time() calls;
    # a wall-clock second boundary may legitimately add one second.
    assert 63072000 <= row["refresh_expires"] - (row["expires"] - 3600) <= 63072001
    advance_oauth_clock(monkeypatch, row["expires"] + 1)
    oauth.store.execute("UPDATE clients SET fetched=?", (row["expires"] + 1,))
    assert initialize(public, old["access_token"]).status_code == 401
    form = {"grant_type": "refresh_token", "client_id": CLIENT, "refresh_token": old["refresh_token"]}
    if resource is not None:
        form["resource"] = resource
    response = public.post("/oauth/token", data=form)
    assert response.status_code == 200, response.text
    new = response.json()
    assert new["access_token"] != old["access_token"]
    assert new["refresh_token"] != old["refresh_token"]
    assert new["expires_in"] == 3600
    assert initialize(public, new["access_token"]).status_code == 200
    rotated = oauth.store.one("SELECT * FROM tokens WHERE refresh_hash=?", (digest(new["refresh_token"]),))
    assert rotated["family"] == row["family"]
    assert rotated["refresh_expires"] == row["refresh_expires"]
    assert rotated["resource"] == row["resource"] == BASE + "/mcp"
    assert rotated["scope"] == row["scope"]
    assert not rotated["revoked"]
    assert oauth.store.one("SELECT refresh_used FROM tokens WHERE jti=?", (row["jti"],))[0] == 1
    claims = oauth.verify_access(new["access_token"])
    assert claims["aud"] == row["resource"]
    assert claims["exp"] - claims["iat"] == 3600
    assert refresh(public, old["refresh_token"]).status_code == 400
    assert initialize(public, new["access_token"]).status_code == 401
    assert refresh(public, new["refresh_token"]).status_code == 400


@pytest.mark.parametrize("seconds_before_expiry,expected", [(1, 200), (0, 400), (-1, 400)])
def test_absolute_family_expiry_730_days(apps, monkeypatch, seconds_before_expiry, expected):
    _, public, oauth = apps
    old = tokens(public)
    row = oauth.store.one("SELECT * FROM tokens WHERE refresh_hash=?", (digest(old["refresh_token"]),))
    advance_oauth_clock(monkeypatch, row["refresh_expires"] - seconds_before_expiry)
    oauth.store.execute("UPDATE clients SET fetched=?", (row["refresh_expires"] - seconds_before_expiry,))
    response = refresh(public, old["refresh_token"])
    assert response.status_code == expected
    if expected == 200:
        new = response.json()
        advance_oauth_clock(monkeypatch, row["refresh_expires"])
        oauth.store.execute("UPDATE clients SET fetched=?", (row["refresh_expires"],))
        assert refresh(public, new["refresh_token"]).status_code == 400


@pytest.mark.parametrize("metadata", [dict(META, grant_types=["authorization_code"]),
                                     {k: v for k, v in META.items() if k != "grant_types"}])
def test_refresh_with_cimd_omitting_refresh_grant(apps, metadata):
    _, public, oauth = apps
    oauth.store.cache_client(CLIENT, metadata)
    old = tokens(public)
    assert refresh(public, old["refresh_token"]).status_code == 200
    assert refresh(public, "never-issued").status_code == 400
    for grant in ("password", "client_credentials", "implicit"):
        assert public.post("/oauth/token", data={"client_id": CLIENT, "grant_type": grant}).status_code == 400


@pytest.mark.parametrize("changes", [{"resource": ""}, {"resource": BASE + "/other"},
                                      {"scope": "mcp:read mcp:write offline_access"}])
def test_invalid_refresh_does_not_consume_valid_credential(apps, changes):
    _, public, _ = apps
    old = tokens(public)
    assert refresh(public, old["refresh_token"], **changes).status_code == 400
    assert refresh(public, old["refresh_token"]).status_code == 200


def test_existing_family_deadline_is_not_extended(apps):
    _, public, oauth = apps
    old = tokens(public)
    deadline = int(time.time()) + 2592000
    oauth.store.execute("UPDATE tokens SET refresh_expires=?", (deadline,))
    new = refresh(public, old["refresh_token"]).json()
    row = oauth.store.one("SELECT * FROM tokens WHERE refresh_hash=?", (digest(new["refresh_token"]),))
    assert row["refresh_expires"] == deadline


@pytest.mark.parametrize("requested,checked,expected", [
    ("mcp:read", True, "mcp:read offline_access"),
    ("mcp:read", False, "mcp:read"),
    ("mcp:read offline_access", True, "mcp:read offline_access"),
    ("mcp:read offline_access", False, "mcp:read"),
    ("mcp:read mcp:write", True, "mcp:read mcp:write offline_access"),
    ("mcp:read mcp:write offline_access", False, "mcp:read mcp:write"),
])
def test_offline_checkbox_final_scope_and_binding(apps, monkeypatch, requested, checked, expected):
    _, public, oauth = apps
    advance_oauth_clock(monkeypatch, 1800000000)
    oauth.store.cache_client(CLIENT, META)
    response = public.get("/oauth/authorize", params=auth_params(scope=requested))
    assert response.status_code == 200
    assert 'type="checkbox" name="offline_access" value="1" checked' in response.text
    assert "Verbindung ohne erneute Anmeldung automatisch erneuern" in response.text
    fields = dict(re.findall(r'name="(request_id|csrf)" value="([^"]+)"', response.text))
    fields.update(username="owner", password=PASSWORD, decision="allow",
                  scope="admin", resource="https://evil.invalid/mcp", redirect_uri="https://evil.invalid/cb",
                  state="changed", code_challenge="changed", client_id="unknown")
    if checked:
        fields["offline_access"] = "1"
    response = public.post("/oauth/authorize", data=fields, headers={"Origin": BASE}, follow_redirects=False)
    target = post_redirect_target(response)
    assert target.startswith(REDIRECT + "?")
    params = parse_qs(urlsplit(target).query)
    assert params["state"] == ["a-random-client-state"]
    code = params["code"][0]
    row = oauth.store.one("SELECT * FROM codes WHERE hash=?", (digest(code),))
    assert row["scope"] == expected
    assert row["resource"] == BASE + "/mcp"
    assert row["redirect"] == REDIRECT and row["client"] == CLIENT
    assert row["challenge"] == CHALLENGE
    issued = exchange(public, code)
    assert issued.status_code == 200
    value = issued.json()
    assert value["scope"] == expected
    assert ("refresh_token" in value) == checked
    if checked:
        family = oauth.store.one("SELECT * FROM tokens WHERE refresh_hash=?", (digest(value["refresh_token"]),))
        assert family["refresh_expires"] - (family["expires"] - 3600) == 63072000
        assert refresh(public, value["refresh_token"]).status_code == 200


@pytest.mark.parametrize("selection", ["admin", "mcp:write", "true", "0"])
def test_offline_checkbox_rejects_invalid_values(apps, selection):
    _, public, oauth = apps
    response = public.get("/oauth/authorize", params=auth_params(scope="mcp:read"))
    fields = dict(re.findall(r'name="(request_id|csrf)" value="([^"]+)"', response.text))
    fields.update(username="owner", password=PASSWORD, decision="allow", offline_access=selection)
    response = public.post("/oauth/authorize", data=fields, headers={"Origin": BASE}, follow_redirects=False)
    assert response.status_code in (200, 400)
    if response.status_code == 200:
        assert parse_qs(urlsplit(post_redirect_target(response)).query)["error"] == ["invalid_request"]
    assert oauth.store.one("SELECT COUNT(*) FROM codes")[0] == 0


def test_offline_checkbox_does_not_modify_existing_family(apps):
    _, public, oauth = apps
    old = tokens(public)
    before = dict(oauth.store.one("SELECT * FROM tokens WHERE refresh_hash=?", (digest(old["refresh_token"]),)))
    tokens(public, scope="mcp:read")
    after = dict(oauth.store.one("SELECT * FROM tokens WHERE refresh_hash=?", (digest(old["refresh_token"]),)))
    assert before == after
    assert refresh(public, old["refresh_token"]).status_code == 200


def test_offline_checkbox_duplicate_parameter_rejected(apps):
    public = apps[1]
    response = public.get("/oauth/authorize", params=auth_params(scope="mcp:read"))
    fields = dict(re.findall(r'name="(request_id|csrf)" value="([^"]+)"', response.text))
    fields.update(username="owner", password=PASSWORD, decision="allow")
    from urllib.parse import urlencode
    body = urlencode(list(fields.items()) + [("offline_access", "1"), ("offline_access", "admin")])
    response = public.post("/oauth/authorize", content=body,
                           headers={"Origin": BASE, "Content-Type": "application/x-www-form-urlencoded"})
    assert response.status_code == 400


def test_offline_only_opt_out_does_not_gain_resource_scope(apps):
    _, public, oauth = apps
    response = public.get("/oauth/authorize", params=auth_params(scope="offline_access"))
    fields = dict(re.findall(r'name="(request_id|csrf)" value="([^"]+)"', response.text))
    fields.update(username="owner", password=PASSWORD, decision="allow")
    response = public.post("/oauth/authorize", data=fields, headers={"Origin": BASE}, follow_redirects=False)
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_scope"
    assert oauth.store.one("SELECT COUNT(*) FROM codes")[0] == 0


def test_case_insensitive_content_types_accepted(apps):
    _, public, _ = apps
    code = authorize(public)
    from urllib.parse import urlencode
    body = urlencode({"grant_type": "authorization_code", "client_id": CLIENT, "code": code,
                      "redirect_uri": REDIRECT, "code_verifier": VERIFIER, "resource": BASE + "/mcp"})
    response = public.post("/oauth/token", content=body,
                           headers={"Content-Type": "Application/X-WWW-Form-Urlencoded ; charset=utf-8"})
    assert response.status_code == 200
    denied = public.post("/mcp", content=json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                                                     "params": {"name": "current_time", "arguments": {}}}),
                         headers={"Content-Type": "Application/JSON ; charset=utf-8"})
    assert denied.status_code == 401
    assert denied.json()["result"]["isError"] is True


def test_cimd_stale_fallback_only_on_transient_errors(config, monkeypatch):
    oauth = OAuthService(config)
    now = int(time.time())
    oauth.store.execute("INSERT OR REPLACE INTO clients VALUES (?, ?, ?)",
                        (CLIENT, json.dumps(META), now - 7200))
    real_client = httpx.Client
    monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(
        transport=httpx.MockTransport(lambda req: httpx.Response(503)), **kwargs))
    assert oauth.query_client(CLIENT).client_id == CLIENT
    monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(
        transport=httpx.MockTransport(lambda req: (_ for _ in ()).throw(httpx.ConnectTimeout("timeout"))), **kwargs))
    assert oauth.query_client(CLIENT).client_id == CLIENT
    monkeypatch.setattr("oauth_server.httpx.Client", lambda **kwargs: real_client(
        transport=httpx.MockTransport(lambda req: httpx.Response(404)), **kwargs))
    assert oauth.query_client(CLIENT) is None
    oauth.store.close()


def test_token_endpoint_triggers_periodic_cleanup(apps, monkeypatch):
    _, public, oauth = apps
    oauth.store.execute(
        "INSERT INTO tokens (jti,client,username,scope,resource,expires,refresh_hash,refresh_expires,family) VALUES (?,?,?,?,?,?,?,?,?)",
        ("expired-jti", CLIENT, "owner", "mcp:read", BASE + "/mcp", 1, None, 0, "fam"))
    monkeypatch.setattr("oauth_server.time.monotonic", lambda: 10.0)
    oauth._last_cleanup = None
    public.post("/oauth/token", data={"grant_type": "refresh_token", "client_id": CLIENT, "refresh_token": "none"})
    assert oauth.store.one("SELECT * FROM tokens WHERE jti='expired-jti'") is None


@pytest.mark.parametrize("legacy", [False, True])
def test_unprivileged_calls_stop_before_tool_dispatch(apps, legacy):
    lan, public, _ = apps
    client = public if legacy else lan
    tools, headers = tools_list(client, "test-only-legacy-token" if legacy else None)
    assert not OAUTH_ONLY.intersection(tool["name"] for tool in tools)
    for name in sorted(WRITE_TOOLS | OAUTH_ONLY):
        response = client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0", "id": 17, "method": "tools/call",
            "params": {"name": name, "arguments": {}},
        })
        result = rpc_response(response)["result"]
        assert result["isError"], name
        message = result["content"][0]["text"]
        assert "authenticated OAuth listener" in message or "mcp:write scope" in message, name
    response = client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 18, "method": "tools/call",
        "params": {"name": "openclaw_resource_get", "arguments": {"resource_id": "telegram-topics.config"}},
    })
    assert "OAUTH_REQUIRED" in rpc_response(response)["result"]["content"][0]["text"]
