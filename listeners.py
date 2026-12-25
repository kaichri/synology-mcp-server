"""Two separate MCP applications sharing one tool registry and business logic."""
import asyncio
from contextlib import contextmanager
import hashlib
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
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from mcp.types import CallToolResult, TextContent
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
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
from parqet_proxy import ParqetProxy, is_read_only
import parqet_signin


# ------------------------------------------------------------
# Logging safety (M2). Third-party SDK, HTTP and SSE loggers print session IDs,
# full request URLs (incl. query and OAuth parameters), tool arguments, headers
# and exception texts. Their records never reach a handler unchanged: each one
# is rebuilt from a fixed allowlist of safe texts and forwarded to the root
# handlers. Nothing of an unknown message is copied, so this is no regex redaction.
# ------------------------------------------------------------
_SANITIZED_LOGGERS = {
    "mcp": logging.INFO,            # SDK server/client: session IDs, tool args at DEBUG
    "httpx": logging.INFO,          # request line with full URL
    "httpx2": logging.INFO,         # same, used by the MCP SDK client
    "httpcore": logging.WARNING,    # raw headers/bodies at DEBUG
    "httpcore2": logging.WARNING,
    "sse_starlette": logging.WARNING,  # SSE chunks (tool results) at DEBUG
    "urllib3": logging.WARNING,     # request paths incl. query at DEBUG
    "uvicorn": logging.INFO,        # includes error children and preformatted lifespan tracebacks
}
_SAFE_FIXED_MESSAGES = frozenset({
    "StreamableHTTP session manager started",
    "StreamableHTTP session manager shutting down",
    "Error handling POST request",
    "Error in message router",
    "Error in SSE writer",
    "SSE response error",
    "Error in standalone SSE writer",
    "Error in standalone SSE response",
    "Error replaying events",
    "Stateless session crashed",
    "Error parsing SSE message",
    "request handler raised",
    "Waiting for application startup.",
    "Application startup complete.",
    "Application startup failed. Exiting.",
    "Waiting for application shutdown.",
    "Application shutdown complete.",
    "Application shutdown failed. Exiting.",
    "Shutting down",
    "Exception in ASGI application",
})
_UVICORN_EVENTS = {
    "Started server process [%d]": "Started server process",
    "Finished server process [%d]": "Finished server process",
    "Uvicorn running on %s://%s:%d (Press CTRL+C to quit)": "Uvicorn listening",
    "Cancel %s running task(s), timeout graceful shutdown exceeded": "Graceful shutdown timed out",
    "Exception in ASGI application\n": "Exception in ASGI application",
    "Exception in 'lifespan' protocol\n": "Exception in lifespan protocol",
}
# f-string messages of the SDK: only the fixed prefix decides, the variable rest is dropped.
_SAFE_PREFIXES = (
    ("Created new transport with session ID:", "MCP session created"),
    ("Terminating session:", "MCP session terminated"),
    ("Received session ID:", "Remote MCP session established"),
    ("Rejected request with unknown or expired session ID:", "MCP request with unknown or expired session rejected"),
    ("Refusing to open a new session:", "MCP session limit reached"),
    ("GET stream not opened:", "Remote MCP GET stream not opened"),
    ("GET stream disconnected, reconnecting", "Remote MCP GET stream disconnected, reconnecting"),
    ("Unknown SSE event:", "Remote MCP sent an unknown SSE event"),
)
_SAFE_TOOL_TEMPLATES = {
    "Tool %r failed: %r": "Tool %s failed",
    "Tool %r rejected arguments: %r": "Tool %s rejected arguments",
    "Tool %r raised an unexpected exception": "Tool %s raised an unexpected exception",
}
_HTTP_TEMPLATE = 'HTTP Request: %s %s "%s %d %s"'
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


def _exception_summary(exc_info) -> str:
    """Exception class and code locations only; never the exception text or local values."""
    if not exc_info or exc_info is True or not isinstance(exc_info, tuple) or exc_info[0] is None:
        return ""
    import os
    import traceback
    frames = traceback.extract_tb(exc_info[2])[-4:]
    where = "; ".join(f"{os.path.basename(f.filename)}:{f.lineno} {f.name}" for f in frames)
    return f" [exception {exc_info[0].__name__}{' at ' + where if where else ''}]"


def _safe_message(record: logging.LogRecord, tool_names: frozenset[str]) -> str:
    template = record.msg if isinstance(record.msg, str) else ""
    args = record.args if isinstance(record.args, tuple) else ()
    if record.name.startswith("uvicorn."):
        if template in _UVICORN_EVENTS:
            return _UVICORN_EVENTS[template]
        if record.name == "uvicorn.error.youtube":
            if template == "YouTube fetch limited: stage=%s route=%s status=429 cooldown_seconds=%s":
                return "YouTube fetch limited: status=429"
            if (template == "YouTube tool: tool=%s outcome=%s queue_ms=%.0f fetch_ms=%.0f cache=%s"
                    and len(args) == 5 and args[0] in tool_names
                    and args[1] in ("cached", "cooldown", "queue_timeout", "returned", "cancelled", "error")
                    and all(type(v) in (float, int) for v in args[2:4])
                    and args[4] in ("hit", "miss", "not_applicable")):
                return template % args
    if template == _HTTP_TEMPLATE and len(args) == 5:
        method = str(args[0]).upper()
        status = args[3] if isinstance(args[3], int) else 0
        return f"HTTP request {method if method in _HTTP_METHODS else 'OTHER'} -> {status}"
    if template in _SAFE_TOOL_TEMPLATES and args:
        name = args[0] if isinstance(args[0], str) and args[0] in tool_names else "<tool>"
        return _SAFE_TOOL_TEMPLATES[template] % name
    if not args:
        if template in _SAFE_FIXED_MESSAGES:
            return template
        for prefix, text in _SAFE_PREFIXES:
            if template.startswith(prefix):
                return text
        if template.startswith("Session ") and template.endswith(" idle timeout"):
            return "MCP session idle timeout"
        if template.startswith("Session ") and template.endswith(" crashed"):
            return "MCP session crashed"
    return "third-party log message suppressed"


class _SanitizingForwarder(logging.Handler):
    """Rebuild a third-party record from safe parts and hand it to the root handlers."""

    def __init__(self, tool_names):
        super().__init__()
        self.tool_names = tool_names

    def emit(self, record: logging.LogRecord) -> None:
        try:
            safe = logging.LogRecord(record.name, record.levelno, "", 0,
                                     _safe_message(record, self.tool_names) + _exception_summary(record.exc_info),
                                     None, None)
            safe.created, safe.msecs, safe.relativeCreated = record.created, record.msecs, record.relativeCreated
            safe.thread, safe.threadName, safe.process = record.thread, record.threadName, record.process
            root = logging.getLogger()
            if root.isEnabledFor(safe.levelno):
                root.handle(safe)
        except Exception:
            self.handleError(record)

    def handleError(self, record):  # never print the original record
        pass


def install_log_safety(tool_names=()) -> None:
    """Snapshot the local registry after Uvicorn config, before accepting requests."""
    trusted = frozenset(tool_names)
    for name, level in _SANITIZED_LOGGERS.items():
        logger = logging.getLogger(name)
        logger.setLevel(level)
        logger.propagate = False
        for handler in list(logger.handlers):
            if not isinstance(handler, _SanitizingForwarder) or handler.tool_names != trusted:
                logger.removeHandler(handler)
        if not logger.handlers:
            logger.addHandler(_SanitizingForwarder(trusted))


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
    "openportfolio_operation_prepare",
    "openportfolio_operation_cancel",
    "openportfolio_import_preview",
    "openportfolio_sync",
})

# OpenPortfolio (M6) exposes private financial data: OAuth listener only, operator allowlist on top.
OPENPORTFOLIO_TOOLS = frozenset({
    "openportfolio_overview",
    "openportfolio_master_data",
    "openportfolio_positions",
    "openportfolio_transactions",
    "openportfolio_performance",
    "openportfolio_income",
    "openportfolio_cash",
    "openportfolio_credit",
    "openportfolio_collateral",
    "openportfolio_credit_simulation",
    "openportfolio_imports",
    "openportfolio_operations",
    "openportfolio_operation_prepare",
    "openportfolio_operation_cancel",
    "openportfolio_import_preview",
    "openportfolio_sync",
})

# OpenClaw is authenticated with its own token at the LAN HTTP boundary and is a regular client with
# the single scope mcp:read. Of CK MCP's own tools it gets these two, and the OpenPortfolio read tools
# once its identity is an allowlisted operator; administrative tools stay closed. Mirrored upstream
# tools follow the scope alone, as for every other client. Write tools such as openportfolio_sync need
# mcp:write, which this token never carries: OpenClaw uses a regular OAuth grant for them.
OPENCLAW_SEARCH_PATH = "/openclaw/mcp"
OPENCLAW_SEARCH_TOOLS = frozenset({"web_search", "web_fetch"})
# The same derivation as for OAuth clients: SHA-256 of [subject, client].
OPENCLAW_OWNER = hashlib.sha256(json.dumps(["openclaw", "openclaw-search"]).encode()).hexdigest()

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
SEARCH_MULTI_TOOLS = frozenset({"web_search_multi"})
OAUTH_ONLY = (
    WORKER_TOOLS
    | SEARCH_MULTI_TOOLS
    | OPENPORTFOLIO_TOOLS
    | {"openclaw_topics_get", "openclaw_topics_update"}
)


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


# Explicitly classified read-only local CK MCP tools for read-only OAuth clients
# (such as Google Gemini). Unknown or newly registered local tools fail closed
# until deliberately reviewed and classified here. OpenPortfolio read tools also
# require the client's ck_owner digest to be explicitly allowlisted in
# OPENPORTFOLIO_OPERATORS. Parqet mirrored tools remain governed solely by
# CK MCP scopes (readOnlyHint: true -> mcp:read, everything else -> mcp:write).
READ_ONLY_CLIENT_LOCAL_TOOLS = frozenset({
    "current_time",
    "web_search",
    "web_deep_search",
    "web_fetch",
    "web_search_and_fetch",
    "web_search_multi",
    "youtube_metadata",
    "youtube_transcript",
    "youtube_comments",
    "x_search",
    "x_read_post",
    "x_read_thread",
    "x_search_user",
    "openrouter_get",
    "openclaw_status",
    "openclaw_agents_list",
    "openclaw_models_get",
    "openclaw_cron_list",
    "openclaw_cron_get",
    "openclaw_cron_runs",
    "openclaw_resources_list",
    "openclaw_resource_get",
    "openclaw_topics_get",
    "worker_status",
})


def read_only_client_may_use(name, identity):
    """Fail-closed local tool gate for read-only OAuth clients."""
    if name in OPENPORTFOLIO_TOOLS:
        from openportfolio_client import is_operator
        return required_scope(name) == SCOPE_READ and bool(identity) and is_operator(identity)
    return name in READ_ONLY_CLIENT_LOCAL_TOOLS


def openclaw_may_use(name):
    """CK MCP's own tools that the OpenClaw client may see and call, on top of the scope check."""
    if name in OPENPORTFOLIO_TOOLS:
        from openportfolio_client import is_operator
        return required_scope(name) == SCOPE_READ and is_operator(OPENCLAW_OWNER)
    return name in OPENCLAW_SEARCH_TOOLS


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
            if (search_client and not openclaw_may_use(params.get("name"))
                    and not await oauth.parqet.handles(params.get("name"))):
                return tool_error("This client is restricted to CK MCP web_search and web_fetch and to "
                                  "the read tools granted to it.")
            if params.get("name") in (
                OAUTH_ONLY - WORKER_TOOLS - SEARCH_MULTI_TOOLS - OPENPORTFOLIO_TOOLS
            ):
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
            if identity and await oauth.parqet.handles(tool_name):
                return await self.parqet_call(ctx, oauth, tool_name, scopes)
            client_id = ctx.request.scope.get("mcp_oauth_client_id") if ctx.request is not None else None
            if client_id is not None and oauth.is_read_only_client(client_id) and not read_only_client_may_use(tool_name, identity):
                return tool_error("This tool is not permitted for read-only clients")
        from openclaw_models import actor
        marker = actor.set(identity)
        try:
            result = await call_next(ctx)
        finally:
            actor.reset(marker)
        if ctx.method == "tools/list" and isinstance(result, dict) and "tools" in result:
            external = oauth is not None
            scopes = (ctx.request.scope.get("mcp_oauth_scopes") or set()) if ctx.request is not None else set()
            client_id = ctx.request.scope.get("mcp_oauth_client_id") if ctx.request is not None else None
            read_only_client = bool(external and client_id is not None and oauth.is_read_only_client(client_id))
            tools = []
            mirrored = []
            if external and identity:
                # Parqet tools as Parqet describes them; only the security schemes are those of CK MCP.
                for tool in await oauth.parqet.listed():
                    scope = SCOPE_READ if is_read_only(tool) else SCOPE_WRITE
                    if scope in scopes:
                        schemes = [{"type": "oauth2", "scopes": [scope]}]
                        mirrored.append({**tool, "securitySchemes": schemes,
                                         "_meta": {**(tool.get("_meta") or {}), "securitySchemes": schemes}})
            for tool in result["tools"]:
                if search_client and not openclaw_may_use(tool.get("name")):
                    continue
                if not identity and tool.get("name") in OAUTH_ONLY:
                    continue
                if tool.get("name") in SEARCH_MULTI_TOOLS:
                    from search_router import search_multi_enabled
                    if not search_multi_enabled():
                        continue
                if external:
                    # Admin tools are only advertised to grants that carry the
                    # matching admin scope; normal master clients never see them.
                    if tool.get("name") in ADMIN_READ_TOOLS and SCOPE_ADMIN_READ not in scopes:
                        continue
                    if tool.get("name") in ADMIN_WRITE_TOOLS and SCOPE_ADMIN_WRITE not in scopes:
                        continue
                    req_scope = required_scope(tool.get("name"))
                    if read_only_client and (req_scope != SCOPE_READ or not read_only_client_may_use(tool.get("name"), identity)):
                        continue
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
            return {**result, "tools": tools + mirrored}
        return result

    @staticmethod
    async def parqet_call(ctx, oauth, name, scopes):
        params = ctx.params if isinstance(ctx.params, dict) else vars(ctx.params)
        result = await oauth.parqet.call(name, params.get("arguments"), SCOPE_WRITE in scopes)
        if result is None:
            description = SCOPE_WRITE + " scope is required"
            return tool_error(description, auth_challenge(oauth.config, "insufficient_scope", description,
                                                          scope=SCOPE_WRITE))
        if ctx.protocol_version in MODERN_PROTOCOL_VERSIONS:
            return {"resultType": "complete", **result}
        return result


def auth_challenge(config, error=None, description=None, scope=None):
    value = ('Bearer resource_metadata="' + config.public_base_url
             + '/.well-known/oauth-protected-resource"')
    if scope:
        value += f', scope="{scope}"'
    if error:
        value += f', error="{error}"'
    if description:
        value += f', error_description="{description}"'
    return value


def _initial_auth_scope(config):
    # Omit scope on 401 only when Gemini write opt-in is active so clients
    # without HTTP 403 step-up discover scopes_supported; keep scope="mcp:read"
    # when Gemini is disabled or in read-only mode.
    if config.gemini_enabled and config.gemini_allow_write:
        return None
    return SCOPE_READ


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
    Only /openclaw/mcp requires the dedicated bearer token. It is rewritten to
    the normal MCP route as a grant with mcp:read, so the regular scope checks
    apply, plus a marker that limits CK MCP's own tools (openclaw_may_use).
    """
    def __init__(self, app, token, oauth):
        self.app, self.token, self.oauth = app, token, oauth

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
        scope["mcp_external_oauth"] = self.oauth
        scope["mcp_oauth_scopes"] = {SCOPE_READ}
        scope["ck_owner"] = OPENCLAW_OWNER
        # A session created with the search token is not a LAN /mcp session.
        scope["user"] = AuthenticatedUser(
            AccessToken(token="-", client_id="openclaw-search", scopes=[SCOPE_READ]))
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
            challenge_scope = SCOPE_READ if insufficient else _initial_auth_scope(self.oauth.config)
            challenge = auth_challenge(self.oauth.config, error, scope=challenge_scope)
            body = {"error": error or "unauthorized"}
            # Keep the transport 401/403. Attach the SDK's tool-error result only
            # for identifiable tools/call requests; never execute an unauthenticated RPC.
            message = await self.rejected_tool_call(scope, receive)
            if message is not None:
                description = "mcp:read scope is required" if insufficient else "Authenticate to access the private MCP server"
                tool_challenge = auth_challenge(self.oauth.config, error or "invalid_token", description, scope=challenge_scope)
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
            scope["mcp_oauth_client_id"] = claims["client_id"]
            if ((claims["client_id"] == CLAUDE_CLIENT_ID
                 or (self.oauth.is_gemini_client(claims["client_id"])
                     and self.oauth.config.gemini_allow_write))
                    and SCOPE_WRITE not in token_scopes
                    and scope["method"] == "POST"):
                message, receive = await self.peek_message(receive)
                if message is not None:
                    return await self.step_up(message)(scope, receive, send)
            scope["ck_owner"] = hashlib.sha256(json.dumps([claims["sub"],claims["client_id"]]).encode()).hexdigest()
        if legacy_used:
            # Existing mcp_dart clients also use the legacy token over the Internet.
            scope["headers"] = _clamp_protocol_headers(scope["headers"])
        # The SDK binds a session to this principal. Never put the real token here.
        principal = "legacy" if legacy_used else scope["ck_owner"]
        scope["user"] = AuthenticatedUser(
            AccessToken(token="-", client_id=principal, scopes=sorted(token_scopes)))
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
        lan.add_middleware(OpenClawSearchAuthorization, token=config.openclaw_search_token, oauth=oauth)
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
    oauth.parqet = ParqetProxy(oauth.store, mcp.list_tools)
    external.router.routes.extend(parqet_signin.Pages(oauth, oauth.parqet).routes())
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
    # After uvicorn.Config (dictConfig) and before the first request or upstream call.
    install_log_safety(tool.name for tool in await mcp.list_tools())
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
                from search_providers import close_shared_clients as close_search_clients
                await close_search_clients()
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


_STARTUP_FIELDS = frozenset({
    "MCP_PUBLIC_BASE_URL", "MCP_OAUTH_USERNAME", "MCP_OAUTH_PASSWORD_HASH", "MCP_OAUTH_DATABASE",
    "MCP_ACCESS_TOKEN_SECONDS", "MCP_REFRESH_TOKEN_SECONDS", "MCP_AUTH_CODE_SECONDS",
    "MCP_ALLOW_LEGACY_TOKEN", "MCP_OAUTH_USERNAME_FILE", "MCP_OAUTH_PASSWORD_HASH_FILE",
    "MCP_AUTH_TOKEN_FILE", "OPENCLAW_SEARCH_CLIENT_TOKEN", "OPENCLAW_SEARCH_CLIENT_TOKEN_FILE",
    "OPENCLAW_SEARCH_TOKEN_PATH",
    "MCP_OAUTH_GEMINI_CLIENT_ID", "MCP_OAUTH_GEMINI_REDIRECT_URI", "MCP_OAUTH_GEMINI_ALLOW_WRITE",
})


def main(mcp):
    try:
        asyncio.run(serve(mcp))
    except (ValueError, OSError, sqlite3.Error) as exc:
        # SystemExit writes directly to stderr. Only emit a known field or fixed code.
        field = exc.args[0].partition(" ")[0] if exc.args and isinstance(exc.args[0], str) else ""
        code = "CK_DATABASE" if isinstance(exc, sqlite3.Error) else "CK_IO" if isinstance(exc, OSError) else "CK_CONFIG"
        raise SystemExit("MCP startup failed: " + (field if field in _STARTUP_FIELDS else code)) from None
