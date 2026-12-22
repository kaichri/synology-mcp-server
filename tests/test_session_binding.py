"""SC-07: an MCP session is bound to the authenticated client that created it."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
from starlette.testclient import TestClient

import listeners
from server import mcp
from test_oauth import (  # noqa: F401 (fixtures)
    META,
    apps,
    authorize,
    config,
    exchange,
    initialize,
    password_hash,
    refresh,
    rpc_response,
    tokens,
    tools_list,
)
from test_openportfolio import OTHER_CLIENT, OTHER_REDIRECT

LEGACY = "test-only-legacy-token"
LISTING = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
CALL = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "current_time", "arguments": {}}}
ADMIN_TOOL = "worker_providers_list"


def other_token(public, oauth, scope="mcp:read offline_access"):
    oauth.store.cache_client(
        OTHER_CLIENT, dict(META, client_id=OTHER_CLIENT, redirect_uris=[OTHER_REDIRECT]))
    code = authorize(public, client_id=OTHER_CLIENT, redirect_uri=OTHER_REDIRECT, scope=scope)
    return exchange(public, code, client_id=OTHER_CLIENT,
                    redirect_uri=OTHER_REDIRECT).json()["access_token"]


def without_auth(headers):
    return {key: value for key, value in headers.items() if key.lower() != "authorization"}


def with_auth(headers, token):
    stolen = dict(headers)
    stolen["Authorization"] = "Bearer " + token
    return stolen


def assert_not_found(response, session_id):
    assert response.status_code == 404
    assert session_id not in response.text
    assert "result" not in response.text


def test_session_id_alone_does_not_authorize(apps):
    _, public, _ = apps
    own = tools_list(public, tokens(public)["access_token"])[1]
    session_id = own["Mcp-Session-Id"]
    anonymous = without_auth(own)
    assert public.post("/mcp", headers=anonymous, json=LISTING).status_code == 401
    assert public.delete("/mcp", headers=anonymous).status_code == 401
    assert "result" in rpc_response(public.post("/mcp", headers=own, json=LISTING))


@pytest.mark.parametrize("foreign", ["oauth", "legacy"])
def test_foreign_credential_cannot_use_or_end_a_session(apps, foreign):
    _, public, oauth = apps
    own = tools_list(public, tokens(public)["access_token"])[1]
    session_id = own["Mcp-Session-Id"]
    token = other_token(public, oauth) if foreign == "oauth" else LEGACY
    stolen = with_auth(own, token)
    assert_not_found(public.post("/mcp", headers=stolen, json=LISTING), session_id)
    assert_not_found(public.post("/mcp", headers=stolen, json=CALL), session_id)
    assert_not_found(public.delete("/mcp", headers=stolen), session_id)
    get_headers = dict(stolen, Accept="text/event-stream", **{"MCP-Protocol-Version": "2025-11-25"})
    assert_not_found(public.get("/mcp", headers=get_headers), session_id)
    # The rejected attempts neither leaked data nor terminated the owner's session.
    assert "result" in rpc_response(public.post("/mcp", headers=own, json=LISTING))
    assert "result" in rpc_response(public.post("/mcp", headers=own, json=CALL))


def test_oauth_client_cannot_use_a_legacy_session(apps):
    _, public, oauth = apps
    legacy = tools_list(public, LEGACY)[1]
    stolen = with_auth(legacy, other_token(public, oauth))
    assert_not_found(public.post("/mcp", headers=stolen, json=LISTING), legacy["Mcp-Session-Id"])
    assert_not_found(public.delete("/mcp", headers=stolen), legacy["Mcp-Session-Id"])
    assert "result" in rpc_response(public.post("/mcp", headers=legacy, json=LISTING))


def test_session_survives_owner_token_refresh(apps):
    _, public, _ = apps
    issued = tokens(public)
    own = tools_list(public, issued["access_token"])[1]
    renewed = refresh(public, issued["refresh_token"]).json()["access_token"]
    opened = with_auth(own, renewed)
    assert "result" in rpc_response(public.post("/mcp", headers=opened, json=LISTING))
    assert "result" in rpc_response(public.post("/mcp", headers=opened, json=CALL))


def test_parallel_authenticated_sessions_stay_isolated(apps):
    _, public, oauth = apps
    first = tools_list(public, tokens(public, scope="mcp:read offline_access")["access_token"])[1]
    admin_token = other_token(public, oauth, scope="mcp:read mcp:admin:read offline_access")
    admin = tools_list(public, admin_token)[1]

    def first_names(headers):
        response = public.post("/mcp", headers=headers, json=LISTING)
        return {tool["name"] for tool in rpc_response(response)["result"]["tools"]}

    assert ADMIN_TOOL not in first_names(first)
    assert ADMIN_TOOL in first_names(admin)

    def call(i):
        headers = admin if i % 2 else first
        response = public.post(
            "/mcp", headers=headers,
            json={"jsonrpc": "2.0", "id": 1000 + i, "method": "tools/list"})
        assert response.status_code == 200
        payload = rpc_response(response)
        assert payload["id"] == 1000 + i
        return i % 2 == 1, ADMIN_TOOL in {tool["name"] for tool in payload["result"]["tools"]}

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(call, range(40)))
    assert all(has_admin is is_admin for is_admin, has_admin in results)


def test_openclaw_search_and_lan_sessions_do_not_cross(config, password_hash):
    search_token = "search-client-token-" + "x" * 32
    lan, _, oauth = listeners.create_apps(mcp, replace(config, openclaw_search_token=search_token))
    search_headers = {
        "Accept": "application/json, text/event-stream",
        "Host": "192.168.1.50:8000",
        "Authorization": "Bearer " + search_token,
    }
    lan_headers = {"Accept": "application/json, text/event-stream",
                   "Host": "192.168.1.50:8000"}
    try:
        with TestClient(lan, base_url="http://192.168.1.50:8000") as client:
            search_init = client.post(
                "/openclaw/mcp", headers=search_headers,
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                 "clientInfo": {"name": "binding-test", "version": "1"}}})
            assert "result" in rpc_response(search_init)
            search_session = dict(
                search_headers, **{"MCP-Protocol-Version": "2025-11-25",
                                   "Mcp-Session-Id": search_init.headers["mcp-session-id"]})
            assert client.post(
                "/openclaw/mcp", headers=search_session,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code == 202
            listed = client.post("/openclaw/mcp", headers=search_session, json=LISTING)
            assert {tool["name"] for tool in rpc_response(listed)["result"]["tools"]} == {
                "web_search", "web_fetch"}
            # The LAN /mcp path cannot reuse the search-token session.
            assert client.post("/mcp", headers=search_session, json=LISTING).status_code == 404

            lan_headers = dict(lan_headers, **{"MCP-Protocol-Version": "2025-11-25"})
            lan_init = client.post(
                "/mcp", headers=lan_headers,
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                 "clientInfo": {"name": "binding-test", "version": "1"}}})
            assert "result" in rpc_response(lan_init)
            lan_session = dict(lan_headers, **{"Mcp-Session-Id": lan_init.headers["mcp-session-id"]})
            assert client.post(
                "/mcp", headers=lan_session,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code == 202
            assert "result" in rpc_response(client.post("/mcp", headers=lan_session, json=LISTING))
            # The token-gated path cannot take over an unauthenticated LAN session.
            assert client.post(
                "/openclaw/mcp",
                headers=dict(search_session, **{"Mcp-Session-Id": lan_session["Mcp-Session-Id"]}),
                json=LISTING).status_code == 404
    finally:
        oauth.store.close()
