"""Worker MCP management API as an internal, authenticated admin upstream.

Optional service: an unset ``WORKER_MCP_ADMIN_READ_TOKEN_FILE`` or
``WORKER_MCP_ADMIN_WRITE_TOKEN_FILE`` disables the matching admin tools without
touching any other tool or the OAuth listeners. Read and write tools use two
separately provisioned worker tokens with the scopes ``worker:admin:read`` and
``worker:admin:write``; neither token implies the other. One call is exactly
one upstream request: there is no retry, no fallback, and a structured worker
refusal is passed through as data.

On the gateway, the admin tools additionally require the dedicated OAuth scopes
``mcp:admin:read`` and ``mcp:admin:write`` (never the regular read/write
scopes), and an owner digest from the matching operator allowlist. Because two
OAuth grants of the same (subject, client_id) pair cannot be distinguished by
the owner digest, admin writes stay disabled unless the operator explicitly
enables them with ``WORKER_MCP_ALLOW_ADMIN_WRITE=true`` in addition to the
write token and allowlist.
"""
import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import time

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from openclaw_models import actor
from worker_client import Fault, _number, _secret, cause_of, check

_log = logging.getLogger(__name__)

READ_TOOLS = frozenset({
    "worker_status", "worker_providers_list", "worker_config_get",
    "worker_usage_get", "worker_history",
})
WRITE_TOOLS = frozenset({"worker_provider_update", "worker_config_update"})
PRECHECK_TOOLS = frozenset({"worker_precheck"})
TOOLS = READ_TOOLS | WRITE_TOOLS | PRECHECK_TOOLS
_OWNER = re.compile(r"[0-9a-f]{64}")
MAX_RELEASE_CHARS = 512
MAX_PATCH_KEYS = 64
MAX_PATCH_VALUE_CHARS = 4096
MAX_ANSWER_CHARS = 262144
_admin_blocked_until = 0.0

_ERROR_KEYS = frozenset({"code", "detail", "fields", "gated"})


def _token_file(kind):
    name = {
        "read": "WORKER_MCP_ADMIN_READ_TOKEN_FILE",
        "write": "WORKER_MCP_ADMIN_WRITE_TOKEN_FILE",
        "precheck": "WORKER_MCP_PRECHECK_TOKEN_FILE",
    }[kind]
    return os.environ.get(name, "").strip()


def _operators(kind):
    """Operator allowlist of the admin scope as sha256 ck_owner digests. Empty
    or malformed disables the admin scope instead of granting every OAuth
    caller access to the privileged worker admin tokens. The digest identifies
    the verified (subject, client_id) pair; the per-grant admin scope is checked
    separately before this allowlist is consulted."""
    name = "WORKER_MCP_ADMIN_READ_OPERATORS" if kind == "read" else "WORKER_MCP_ADMIN_WRITE_OPERATORS"
    raw = os.environ.get(name, "").strip()
    if not raw:
        return set()
    entries = [item.strip().lower() for item in raw.split(",") if item.strip()]
    if not entries or any(not _OWNER.fullmatch(item) for item in entries):
        raise Fault("CONFIG")
    return set(entries)


def _operator_allowed(kind, owner):
    return any(hmac.compare_digest(owner, item) for item in _operators(kind))


def _admin_write_enabled():
    """Admin writes are opt-in: the operator digest cannot distinguish grants of
    the same (subject, client_id) pair, so a write grant needs an explicit,
    separate enable switch in addition to its scope, token and allowlist."""
    raw = os.environ.get("WORKER_MCP_ALLOW_ADMIN_WRITE", "false").strip().lower()
    if raw not in ("true", "false"):
        raise Fault("CONFIG")
    return raw == "true"


class AdminConfig:
    __slots__ = ("url", "token", "connect", "cooldown", "deadline")

    def __init__(self, url, token, connect, cooldown, deadline):
        self.url = url
        self.token = token
        self.connect = connect
        self.cooldown = cooldown
        self.deadline = deadline


def from_env(kind):
    """Reads the admin configuration of one kind. ``None`` disables the tools
    of that kind instead of touching anything else."""
    url = os.environ.get("WORKER_MCP_URL", "").strip()
    if not url or not _token_file(kind):
        return None
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    check(parts.scheme in {"http", "https"} and parts.hostname and not parts.username
          and not parts.password and not parts.query and not parts.fragment, "CONFIG")
    return AdminConfig(
        url=url,
        token=_secret(_token_file(kind)),
        connect=_number("WORKER_MCP_CONNECT_TIMEOUT_SECONDS", 3, 1, 30),
        cooldown=_number("WORKER_MCP_COOLDOWN_SECONDS", 30, 1, 600),
        deadline=_number("WORKER_MCP_ADMIN_DEADLINE_SECONDS", 60, 5, 300),
    )


def _digest(arguments):
    return hashlib.sha256(json.dumps(arguments, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _validate(tool, arguments):
    """Refuses a malformed call before any connection. The worker re-checks
    everything; this only keeps obvious mistakes off the internal route."""
    if tool in WRITE_TOOLS:
        patch = arguments.get("patch")
        check(isinstance(patch, dict) and 1 <= len(patch) <= MAX_PATCH_KEYS, "PATCH",
              field="patch", minimum_keys=1, maximum_keys=MAX_PATCH_KEYS)
        for key, value in patch.items():
            check(isinstance(key, str) and key.startswith("WORKER_") and len(key) <= 128
                  and isinstance(value, str) and len(value) <= MAX_PATCH_VALUE_CHARS,
                  "PATCH", field="patch", maximum_value=MAX_PATCH_VALUE_CHARS)
        release = arguments.get("operator_release") or ""
        check(isinstance(release, str) and len(release) <= MAX_RELEASE_CHARS, "RELEASE",
              field="operator_release", maximum=MAX_RELEASE_CHARS)
    elif tool == "worker_history":
        limit = arguments.get("limit")
        check(limit is None or (type(limit) is int and 1 <= limit <= 100), "LIMIT",
              field="limit", minimum=1, maximum=100)
        include = arguments.get("include_result")
        check(include is None or isinstance(include, bool), "ARGUMENT", field="include_result")
    elif tool == "worker_usage_get":
        for field in ("from", "to"):
            value = arguments.get(field)
            check(value is None or (isinstance(value, str) and 0 < len(value) <= 40), "WINDOW",
                  field=field, maximum_chars=40)
    elif tool in ("worker_status", "worker_precheck"):
        order = arguments.get("order")
        check(order is None or isinstance(order, dict), "ARGUMENT", field="order")


def _configured_tokens():
    """Every provisioned worker token, for the redaction check of every answer."""
    tokens = []
    for kind in ("read", "write", "precheck"):
        if _token_file(kind):
            path = _token_file(kind)
            try:
                tokens.append(_secret(path))
            except Fault:
                pass
    return tokens


async def admin_call(tool, arguments):
    """Runs exactly one management request against Worker MCP with the scoped
    token of the tool kind. Structured worker errors pass through as data."""
    global _admin_blocked_until
    check(tool in TOOLS, "CONFIG")
    check(isinstance(arguments, dict), "ARGUMENT")
    owner = actor.get()
    check(owner, "OAUTH")
    kind = "write" if tool in WRITE_TOOLS else "precheck" if tool in PRECHECK_TOOLS else "read"
    if kind in ("read", "write"):
        if not _operators(kind):
            raise Fault("NOT_CONFIGURED")
        if not _operator_allowed(kind, owner):
            raise Fault("FORBIDDEN")
    # Authorization is decided before the feature switch: a non-allowlisted
    # caller stays FORBIDDEN even while admin writes are disabled, while an
    # allowlisted caller receives NOT_CONFIGURED until the operator opts in.
    if kind == "write" and not _admin_write_enabled():
        raise Fault("NOT_CONFIGURED")
    config = from_env(kind)
    check(config, "NOT_CONFIGURED")
    _validate(tool, arguments)
    if time.monotonic() < _admin_blocked_until:
        raise Fault("UNAVAILABLE")
    if tool in WRITE_TOOLS:
        # The audit record carries the authenticated caller, the operation and
        # a fingerprint of the arguments; the worker ledger carries the full
        # before/after of the change.
        _log.warning("worker admin action=%s actor=%s operation=%s", tool, owner[:12], _digest(arguments))

    headers = {"Authorization": "Bearer " + config.token}
    timeout = httpx2.Timeout(connect=config.connect, read=config.deadline, write=config.deadline,
                             pool=config.connect)
    worker_dispatch = "not_sent"
    timeout_scope = asyncio.timeout(config.deadline)
    try:
        async with timeout_scope:
            async with httpx2.AsyncClient(headers=headers, timeout=timeout, trust_env=False,
                                          follow_redirects=False) as client:
                transport = streamable_http_client(config.url, http_client=client)
                async with Client(transport, read_timeout_seconds=config.deadline) as upstream:
                    # Once the call starts, Worker MCP may already have received
                    # the request; a failure is no longer a pre-call refusal.
                    worker_dispatch = "possibly_sent"
                    result = await upstream.session.call_tool(tool, arguments)
    except TimeoutError:
        raise Fault("TIMEOUT", worker_dispatch) from None
    except Exception as exc:
        if timeout_scope.expired():
            # A transport error while unwinding the deadline cancellation is
            # still a timeout: Worker MCP may have received the request.
            raise Fault("TIMEOUT", worker_dispatch) from None
        _admin_blocked_until = time.monotonic() + config.cooldown
        fault = Fault("UNAVAILABLE", worker_dispatch)
        fault.cause = cause_of(exc)
        raise fault from None

    text = "".join(block.text for block in result.content if getattr(block, "type", None) == "text")
    check(len(text) <= MAX_ANSWER_CHARS, "SIZE", "sent")
    try:
        payload = json.loads(text)
    except ValueError:
        raise Fault("RESPONSE", "sent") from None
    check(isinstance(payload, dict), "RESPONSE", "sent")
    for token in _configured_tokens():
        check(token not in json.dumps(payload), "REDACTED", "sent")
    if result.is_error or payload.get("status") == "error":
        # A worker reply is a sent dispatch by definition; keep the gateway
        # envelope uniform so every error states whether the route was reached.
        return {"ok": False, "error": {**_as_error(payload), "worker_dispatch": "sent"}}
    return {"ok": True, "worker": payload}


def _as_error(payload):
    """Normalizes the structured worker refusal of the management surface."""
    if isinstance(payload.get("error"), dict):
        return payload["error"]
    if isinstance(payload.get("error"), str):
        return {"code": "ADMIN_ERROR", "detail": payload["error"]}
    if set(payload) & _ERROR_KEYS and payload.get("code"):
        return {key: payload[key] for key in ("code", "detail", "fields", "gated") if key in payload}
    return {"code": "ADMIN_ERROR", "detail": "the worker refused the call without a structured error"}


async def dispatch(operation, *args):
    try:
        return await operation(*args)
    except Fault as fault:
        error = {"code": fault.code, "worker_dispatch": fault.worker_dispatch, **fault.constraints}
        if fault.code == "UNAVAILABLE":
            error["retry_after_ms"] = int(max(0.0, _admin_blocked_until - time.monotonic()) * 1000)
            if getattr(fault, "cause", None):
                error["cause"] = fault.cause
            if fault.worker_dispatch == "possibly_sent":
                error["detail"] = ("Worker MCP is unavailable after the request was started; the admin route is "
                                   "cooling down. The request may have reached Worker MCP, so do not resend it "
                                   "automatically.")
            else:
                error["detail"] = "Worker MCP is unavailable; the admin route is cooling down."
        elif fault.code == "NOT_CONFIGURED":
            error["detail"] = ("Set WORKER_MCP_URL, the matching WORKER_MCP_ADMIN_READ_TOKEN_FILE, "
                               "WORKER_MCP_ADMIN_WRITE_TOKEN_FILE or WORKER_MCP_PRECHECK_TOKEN_FILE and the "
                               "matching operator allowlist for the admin tools. Admin writes additionally "
                               "require WORKER_MCP_ALLOW_ADMIN_WRITE=true.")
        elif fault.code == "FORBIDDEN":
            error["detail"] = "The authenticated caller is not an operator for this worker admin scope."
        elif fault.worker_dispatch == "possibly_sent":
            error["detail"] = "Worker MCP may have received the request. Do not resend it automatically."
        elif fault.worker_dispatch == "not_sent":
            error["detail"] = "The call was refused before it reached Worker MCP."
        else:
            error["detail"] = "Worker MCP replied, but the gateway could not use the reply."
        return {"ok": False, "error": error}
