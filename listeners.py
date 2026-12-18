"""Two separate MCP applications sharing one tool registry and business logic."""
import asyncio
from contextlib import contextmanager
import logging
import json
import re
import secrets
import signal
import sqlite3
from urllib.parse import urlsplit

import jwt
import uvicorn
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse
from starlette.routing import Route

from oauth_config import OAuthConfig
from oauth_server import (
    CLAUDE_CLIENT_ID,
    SCOPE_ADMIN_READ,
    SCOPE_ADMIN_WRITE,
    SCOPE_READ,
    SCOPE_WRITE,
    OAuthService,
)


WRITE_TOOLS = frozenset({
    "openrouter_update",
    "openclaw_models_update",
    "openclaw_model_test",
    "openclaw_cron_add",
    "openclaw_cron_update",
    "openclaw_cron_remove",
    "openclaw_cron_run",
    "openclaw_resource_update",
    "openclaw_topics_update",
    "worker_execute",
    "worker_provider_update",
    "worker_config_update",
})

# Dedicated CK-MCP search client used by the OpenClaw provider adapter. It is
# authenticated at the LAN HTTP boundary and limited to these read-only tools.
OPENCLAW_SEARCH_PATH = "/openclaw/mcp"
OPENCLAW_SEARCH_TOOLS = frozenset({"web_search", "web_fetch"})

# Administrative Worker MCP tools. They require their own admin scope on top of
# the operator allowlist and the separately provisioned upstream admin token:
# regular OAuth read/write permissions never authorize them.
ADMIN_READ_TOOLS = frozenset({
    "worker_providers_list",
    "worker_config_get",
    "worker_usage_get",
    "worker_history",
})
ADMIN_WRITE_TOOLS = frozenset({
    "worker_provider_update",
    "worker_config_update",
})
ADMIN_TOOLS = ADMIN_READ_TOOLS | ADMIN_WRITE_TOOLS

# Worker MCP is a paid inference upstream and the worker admin surface is
# operator territory: neither ever appears on the unauthenticated LAN listener.
WORKER_TOOLS = frozenset({"worker_execute", "worker_status"}) | ADMIN_TOOLS
OAUTH_ONLY = WORKER_TOOLS | {"openclaw_topics_get", "openclaw_topics_update"}


def required_scope(name):
    """Returns the narrowest OAuth scope that authorizes one tool call."""
    if name in ADMIN_WRITE_TOOLS:
        return SCOPE_ADMIN_WRITE
    if name in ADMIN_READ_TOOLS:
        return SCOPE_ADMIN_READ
    if name in WRITE_TOOLS:
        return SCOPE_WRITE
    return SCOPE_READ


# Claude answers a missing scope only when it arrives as HTTP 403 and ignores the
# challenge inside a tool result. Larger calls keep the regular tool error.
STEP_UP_BODY_BYTES = 1 << 20


def tool_error(text, challenge=None):
    meta = {"mcp/www_authenticate": [challenge]} if challenge else None
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True,
                          meta=meta).model_dump(by_alias=True, exclude_none=True)


class ToolSecurityMetadata:
    """SDK context middleware returns wire dictionaries and enforces per-tool OAuth scopes."""
    async def __call__(self, ctx, call_next):
        oauth = ctx.request.scope.get("mcp_external_oauth") if ctx.request is not None else None
        search_client = bool(
            ctx.request is not None and ctx.request.scope.get("ck_openclaw_search")
        )
        if ctx.method == "tools/call":
            params = ctx.params if isinstance(ctx.params, dict) else vars(ctx.params)
            if search_client and params.get("name") not in OPENCLAW_SEARCH_TOOLS:
                return tool_error("This client is restricted to CK MCP web_search and web_fetch.")
            if params.get("name") in OAUTH_ONLY - WORKER_TOOLS:
                args = params.get("arguments") or {}
                if not isinstance(args, dict) or set(args) & {"chat_id", "chatId", "bot_token", "token", "botToken"}:
                    return tool_error("Forum and bot are server-controlled")
        identity = ctx.request.scope.get("ck_owner") if ctx.request is not None else None
        if ctx.method == "tools/call" and not identity:
            name = params.get("name")
            if name in OAUTH_ONLY or (oauth is None and name in WRITE_TOOLS | {"openrouter_get"}):
                return tool_error("This operation requires the authenticated OAuth listener")
        if oauth is not None and ctx.method == "tools/call":
            tool_name = ctx.params.get("name") if isinstance(ctx.params, dict) else getattr(ctx.params, "name", None)
            scopes = ctx.request.scope.get("mcp_oauth_scopes") or set()
            scope = required_scope(tool_name)
            if scope not in scopes:
                description = scope + " scope is required"
                challenge = auth_challenge(oauth.config, "insufficient_scope", description, scope=scope)
                return tool_error(description, challenge)
        from openclaw_models import actor
        marker = actor.set(identity)
        try:
            result = await call_next(ctx)
        finally:
            actor.reset(marker)
        if ctx.method == "tools/list" and isinstance(result, dict) and "tools" in result:
            external = oauth is not None
            scopes = (ctx.request.scope.get("mcp_oauth_scopes") or set()) if ctx.request is not None else set()
            tools = []
            for tool in result["tools"]:
                if search_client and tool.get("name") not in OPENCLAW_SEARCH_TOOLS:
                    continue
                if not identity and tool.get("name") in OAUTH_ONLY:
                    continue
                if external:
                    # Admin tools are only advertised to grants that carry the
                    # matching admin scope; normal master clients never see them.
                    if tool.get("name") in ADMIN_READ_TOOLS and SCOPE_ADMIN_READ not in scopes:
                        continue
                    if tool.get("name") in ADMIN_WRITE_TOOLS and SCOPE_ADMIN_WRITE not in scopes:
                        continue
                    req_scope = required_scope(tool.get("name"))
                    schemes = [{"type": "oauth2", "scopes": [req_scope]}]
                else:
                    schemes = [{"type": "noauth"}]
                if tool.get("name") == "worker_execute" and "inputSchema" in tool:
                    from worker_client import advertised_schema, discover_properties
                    properties = await discover_properties()
                    tool = {**tool, "inputSchema": advertised_schema(tool["inputSchema"], properties)}
                tools.append({
                    **tool,
                    "securitySchemes": schemes,
                    "_meta": {**tool.get("_meta", {}), "securitySchemes": schemes},
                })
            return {**result, "tools": tools}
        return result


def auth_challenge(config, error=None, description=None, scope="mcp:read"):
    value = ('Bearer resource_metadata="' + config.public_base_url
             + f'/.well-known/oauth-protected-resource", scope="{scope}"')
    if error:
        value += f', error="{error}"'
    if description:
        value += f', error_description="{description}"'
    return value


PROTOCOL_VERSION_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _clamp_protocol_headers(headers):
    clamped = []
    for key, value in headers:
        if key == b"mcp-protocol-version":
            version = value.decode("latin-1").strip()
            if PROTOCOL_VERSION_RE.fullmatch(version) and version > "2025-11-25":
                value = b"2025-11-25"
        clamped.append((key, value))
    return clamped


class ProtocolCompatibility:
    """Preserve the existing mcp_dart protocol-header compatibility on LAN only."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            scope = dict(scope)
            scope["headers"] = _clamp_protocol_headers(scope["headers"])
        await self.app(scope, receive, send)


class OpenClawSearchAuthorization:
    """Token gate for the dedicated CK MCP endpoint used by OpenClaw.

    The existing LAN /mcp listener remains unchanged for trusted LAN clients.
    Only /openclaw/mcp requires the dedicated bearer token and is rewritten to
    the normal MCP route with a marker that restricts tools to web search/fetch.
    """
    def __init__(self, app, token):
        self.app, self.token = app, token

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") != OPENCLAW_SEARCH_PATH:
            return await self.app(scope, receive, send)
        if not self.token:
            response = JSONResponse(
                {"error": "not_found"},
                status_code=404,
                headers={"Cache-Control": "no-store"},
            )
            return await response(scope, receive, send)
        auth_headers = [
            value.decode("latin-1")
            for key, value in scope.get("headers", [])
            if key == b"authorization"
        ]
        valid = False
        if len(auth_headers) == 1:
            parts = auth_headers[0].split()
            if (
                len(parts) == 2
                and parts[0].lower() == "bearer"
                and len(parts[1]) <= 4096
            ):
                valid = secrets.compare_digest(parts[1].encode(), self.token.encode())
        if not valid:
            response = JSONResponse(
                {"error": "invalid_token"},
                status_code=401,
                headers={
                    "WWW-Authenticate": 'Bearer realm="openclaw-search"',
                    "Cache-Control": "no-store",
                },
            )
            return await response(scope, receive, send)
        scope = dict(scope)
        scope["path"] = "/mcp"
        if "raw_path" in scope:
            scope["raw_path"] = b"/mcp"
        scope["ck_openclaw_search"] = True
        await self.app(scope, receive, send)


class ExternalAuthorization:
    def __init__(self, app, oauth):
        self.app, self.oauth = app, oauth

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not (scope["path"] == "/mcp" or scope["path"].startswith("/mcp/")):
            return await self.app(scope, receive, send)
        auth_headers = [value.decode("latin-1") for key, value in scope["headers"] if key == b"authorization"]
        valid, insufficient, error = False, False, None
        legacy_used = False
        token_scopes = set()
        if len(auth_headers) == 1:
            parts = auth_headers[0].split()
            if len(parts) == 2 and parts[0].lower() == "bearer" and len(parts[1]) <= 8192:
                token = parts[1]
                # Explicit legacy compatibility, only when a nonempty secret is configured.
                legacy = self.oauth.config.legacy_token
                if self.oauth.config.allow_legacy_token and legacy and secrets.compare_digest(token.encode(), legacy.encode()):
                    valid = True
                    legacy_used = True
                    token_scopes = {"mcp:read"}
                else:
                    try:
                        claims = await run_in_threadpool(self.oauth.verify_access, token)
                        token_scopes = set(claims["scope"].split())
                        insufficient = "mcp:read" not in token_scopes
                        valid = not insufficient
                    except (jwt.InvalidTokenError, ValueError, TypeError):
                        error = "invalid_token"
            else:
                error = "invalid_token"
        elif auth_headers:
            error = "invalid_token"
        if not valid:
            if insufficient:
                error = "insufficient_scope"
            challenge = auth_challenge(self.oauth.config, error)
            body = {"error": error or "unauthorized"}
            # Keep the transport 401/403. Attach the SDK's tool-error result only
            # for identifiable tools/call requests; never execute an unauthenticated RPC.
            message = await self.rejected_tool_call(scope, receive)
            if message is not None:
                description = "mcp:read scope is required" if insufficient else "Authenticate to access the private MCP server"
                tool_challenge = auth_challenge(self.oauth.config, error or "invalid_token", description)
                result = CallToolResult(content=[TextContent(type="text", text=description)],
                                        is_error=True, meta={"mcp/www_authenticate": [tool_challenge]})
                body = {"jsonrpc": "2.0", "id": message["id"],
                        "result": result.model_dump(by_alias=True, exclude_none=True)}
            response = JSONResponse(body,
                                    status_code=403 if insufficient else 401,
                                    headers={"WWW-Authenticate": challenge, "Cache-Control": "no-store"})
            return await response(scope, receive, send)
        scope = dict(scope)
        # Not a header: cannot be selected by the client or the reverse proxy.
        scope["mcp_external_oauth"] = self.oauth
        scope["mcp_oauth_scopes"] = token_scopes
        if not legacy_used:
            import hashlib
            if (claims["client_id"] == CLAUDE_CLIENT_ID and SCOPE_WRITE not in token_scopes
                    and scope["method"] == "POST"):
                message, receive = await self.peek_message(receive)
                if message is not None:
                    return await self.step_up(message)(scope, receive, send)
            scope["ck_owner"] = hashlib.sha256(json.dumps([claims["sub"],claims["client_id"]]).encode()).hexdigest()
        if legacy_used:
            # Existing mcp_dart clients also use the legacy token over the Internet.
            scope["headers"] = _clamp_protocol_headers(scope["headers"])
        await self.app(scope, receive, send)

    async def peek_message(self, receive):
        """Returns a tools/call that lacks mcp:write, and a receive that replays what was read."""
        events, body, complete = [], bytearray(), False
        while not complete and len(body) <= STEP_UP_BODY_BYTES:
            event = await receive()
            events.append(event)
            if event["type"] != "http.request":
                break
            body.extend(event.get("body", b""))
            complete = not event.get("more_body", False)

        async def replay():
            return events.pop(0) if events else await receive()

        if not complete:
            return None, replay
        try:
            message = json.loads(body)
            # An id that cannot be sent back takes the regular path.
            json.dumps(message, ensure_ascii=False).encode()
        except (ValueError, RecursionError):
            return None, replay
        params = message.get("params") if isinstance(message, dict) else None
        name = params.get("name") if isinstance(params, dict) else None
        if (isinstance(name, str) and message.get("jsonrpc") == "2.0" and message.get("method") == "tools/call"
                and type(message.get("id")) in (str, int) and required_scope(name) == SCOPE_WRITE):
            return message, replay
        return None, replay

    def step_up(self, message):
        """HTTP 403 that lets Claude ask the owner for consent. The tool is not executed."""
        description = SCOPE_WRITE + " scope is required"
        challenge = auth_challenge(self.oauth.config, "insufficient_scope", description,
                                   scope=f"{SCOPE_READ} {SCOPE_WRITE}")
        return JSONResponse({"jsonrpc": "2.0", "id": message["id"], "result": tool_error(description, challenge)},
                            status_code=403, headers={"WWW-Authenticate": challenge, "Cache-Control": "no-store"})

    async def rejected_tool_call(self, scope, receive):
        headers = dict(scope["headers"])
        content_type = headers.get(b"content-type", b"").split(b";", 1)[0].strip().lower()
        if scope["method"] != "POST" or content_type != b"application/json":
            return None
        try:
            async with asyncio.timeout(2):
                body = bytearray()
                while True:
                    event = await receive()
                    if event["type"] != "http.request":
                        return None
                    body.extend(event.get("body", b""))
                    if len(body) > 16384:
                        return None
                    if not event.get("more_body", False):
                        break
                message = json.loads(body)
                if (isinstance(message, dict) and message.get("jsonrpc") == "2.0"
                        and message.get("method") == "tools/call" and type(message.get("id")) in (str, int)):
                    return message
        except (TimeoutError, ValueError, UnicodeError):
            pass
        return None


def create_apps(mcp, config):
    oauth = OAuthService(config)
    if not any(isinstance(item, ToolSecurityMetadata) for item in mcp.middleware):
        mcp.middleware.append(ToolSecurityMetadata())
    public = urlsplit(config.public_base_url)
    public_host = public.netloc
    public_hosts = list(dict.fromkeys([
        public_host,
        public.hostname,
        f"{public.hostname}:443",
        "localhost:8001",
        "127.0.0.1:8001",
        "mcp-server:8001",
    ]))
    lan_security = TransportSecuritySettings(
        allowed_hosts=[config.lan_host, config.lan_host + ":8000", "localhost:8000", "127.0.0.1:8000"],
        allowed_origins=[f"http://{config.lan_host}:8000"])
    external_security = TransportSecuritySettings(
        allowed_hosts=public_hosts,
        allowed_origins=[config.public_base_url])
    # Separate session managers: an unauthenticated LAN session cannot cross into the public listener.
    lan = mcp.streamable_http_app(transport_security=lan_security, stateless_http=False, json_response=False)
    external = mcp.streamable_http_app(transport_security=external_security, stateless_http=False, json_response=False)
    lan.add_middleware(ProtocolCompatibility)
    if config.openclaw_search_token:
        lan.add_middleware(OpenClawSearchAuthorization, token=config.openclaw_search_token)
    async def health(request):
        try:
            row = await run_in_threadpool(oauth.store.one, "SELECT 1 FROM settings WHERE name='signing_key'")
            if row:
                return JSONResponse({"status": "ok"}, headers={"Cache-Control": "no-store"})
        except sqlite3.Error:
            pass
        return JSONResponse({"status": "unavailable"}, status_code=503, headers={"Cache-Control": "no-store"})
    # Only LAN app: the reverse proxy on 8001 does not expose this endpoint.
    lan.router.routes.append(Route("/healthz", health))
    external.router.routes.extend(oauth.routes())
    external.add_middleware(ExternalAuthorization, oauth=oauth)
    return lan, external, oauth


async def serve(mcp):
    config = OAuthConfig.from_env()
    lan, external, oauth = create_apps(mcp, config)
    # Inside Docker bind both interfaces; Compose exposes 8001 exclusively on host loopback.
    class ListenerServer(uvicorn.Server):
        @contextmanager
        def capture_signals(self):
            # One process owns both listeners; do not install competing handlers.
            yield

    servers = [ListenerServer(uvicorn.Config(app, host="0.0.0.0", port=port,
                                           proxy_headers=False, access_log=False, log_level="info",
                                           timeout_graceful_shutdown=15))
               for app, port in ((lan, 8000), (external, 8001))]
    def stop(signum, frame):
        for server in servers:
            if server.should_exit:
                server.force_exit = True
            server.should_exit = True

    previous = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    logging.getLogger(__name__).info("LAN MCP :8000; OAuth / legacy bearer MCP :8001")
    tasks = [asyncio.create_task(server.serve()) for server in servers]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        try:
            for server in servers:
                server.should_exit = True
            await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            try:
                from exa_provider import close_shared_clients
                await close_shared_clients()
            except Exception:
                pass
            try:
                from openclaw_client import close_shared_clients as close_openclaw_clients
                await close_openclaw_clients()
            except Exception:
                pass
            oauth.store.close()
            for sig, handler in previous.items():
                signal.signal(sig, handler)


def main(mcp):
    try:
        asyncio.run(serve(mcp))
    except (ValueError, OSError, sqlite3.Error) as exc:
        raise SystemExit("MCP startup failed: " + str(exc)) from None
