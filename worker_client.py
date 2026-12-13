"""Worker MCP as an internal, authenticated delegation upstream.

Optional service: an unset ``WORKER_MCP_URL`` disables the worker tool without touching
any other tool or the OAuth listeners. One tool call is exactly one upstream order:
there is no retry, no fallback route, and a refused order is never sent again.
"""
import asyncio
import hashlib
import json
import os
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from openclaw_models import actor

TOOL = "worker_execute"
TASK_BYTES = 8000
CONTEXT_BYTES = 16000
DATA_CLASSES = frozenset({"synthetic", "approved", "business", "confidential", "personal"})
FORMATS = frozenset({"text", "json"})
_TOKEN = re.compile(r"[!-~]{16,512}")
_blocked_until = 0.0


class Fault(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def check(ok, code):
    if not ok:
        raise Fault(code)


@dataclass(frozen=True)
class Config:
    url: str
    token: str
    deadline: float
    connect: float
    cooldown: float
    max_timeout_ms: int
    max_output_tokens: int


def _number(name, default, low, high):
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise Fault("CONFIG") from None
    check(low <= value <= high, "CONFIG")
    return value


def _secret(path):
    file = Path(path)
    check(not file.is_symlink() and file.is_file(), "SECRET_MODE")
    # NTFS carries no POSIX permission bits; the deployed container always runs on Linux.
    check(os.name == "nt" or file.stat().st_mode & 0o077 == 0, "SECRET_MODE")
    value = file.read_text(encoding="utf-8").strip()
    check(_TOKEN.fullmatch(value), "SECRET_FORMAT")
    return value


def from_env():
    url = os.environ.get("WORKER_MCP_URL", "").strip()
    if not url:
        return None
    parts = urlsplit(url)
    check(parts.scheme in {"http", "https"} and parts.hostname and not parts.username
          and not parts.password and not parts.query and not parts.fragment, "CONFIG")
    token_file = os.environ.get("WORKER_MCP_TOKEN_FILE", "").strip()
    check(token_file, "CONFIG")
    return Config(
        url=url,
        token=_secret(token_file),
        deadline=_number("WORKER_MCP_DEADLINE_SECONDS", 120, 5, 600),
        connect=_number("WORKER_MCP_CONNECT_TIMEOUT_SECONDS", 3, 1, 30),
        cooldown=_number("WORKER_MCP_COOLDOWN_SECONDS", 30, 1, 600),
        max_timeout_ms=_number("WORKER_MCP_MAX_TIMEOUT_MS", 60000, 1000, 180000),
        max_output_tokens=_number("WORKER_MCP_MAX_OUTPUT_TOKENS", 4000, 1, 32000),
    )


def order_id(owner, supplied, fresh, payload):
    namespace = hashlib.sha256(("worker-order:" + owner).encode()).hexdigest()[:8]
    if supplied:
        seed, discriminator = supplied, "supplied"
    else:
        seed, discriminator = json.dumps(payload, sort_keys=True, separators=(",", ":")), "payload"
    if fresh:
        discriminator += uuid.uuid4().hex
    digest = hashlib.sha256((owner + "\0" + discriminator + "\0" + seed).encode()).hexdigest()[:24]
    return namespace + "-" + digest


def cause_of(exc):
    """Short, safe diagnosis: exception class and HTTP status only, never the message or endpoint."""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    status = getattr(getattr(exc, "response", None), "status_code", None)
    return type(exc).__name__ + ("(HTTP %d)" % status if status else "")


async def execute(task, context, request_id, data_class, cloud_allowed, timeout_ms, max_output_tokens, format, fresh):
    global _blocked_until
    config = from_env()
    check(config, "NOT_CONFIGURED")
    owner = actor.get()
    check(owner, "OAUTH")
    check(0 < len(task.encode()) <= TASK_BYTES, "TASK_TOO_LARGE")
    check(len(context.encode()) <= CONTEXT_BYTES, "CONTEXT_TOO_LARGE")
    check(data_class in DATA_CLASSES, "DATA_CLASS")
    check(format in FORMATS, "FORMAT")
    check(1 <= timeout_ms <= config.max_timeout_ms, "TIMEOUT_LIMIT")
    check(1 <= max_output_tokens <= config.max_output_tokens, "OUTPUT_LIMIT")
    if time.monotonic() < _blocked_until:
        raise Fault("UNAVAILABLE")

    order = {"request_id": "", "task": task, "data_class": data_class, "cloud_allowed": cloud_allowed,
             "timeout_ms": timeout_ms, "max_output_tokens": max_output_tokens, "format": format}
    if context:
        order["context"] = context
    order["request_id"] = order_id(owner, request_id, fresh, order)

    headers = {"Authorization": "Bearer " + config.token}
    timeout = httpx2.Timeout(connect=config.connect, read=config.deadline, write=config.deadline, pool=config.connect)
    try:
        async with asyncio.timeout(config.deadline):
            async with httpx2.AsyncClient(headers=headers, timeout=timeout, trust_env=False,
                                          follow_redirects=False) as client:
                transport = streamable_http_client(config.url, http_client=client)
                async with Client(transport, read_timeout_seconds=config.deadline) as upstream:
                    result = await upstream.call_tool(TOOL, order)
    except TimeoutError:
        # An order that ran out of time stays unresolved upstream; only Worker MCP settles it.
        raise Fault("TIMEOUT") from None
    except Exception as exc:
        _blocked_until = time.monotonic() + config.cooldown
        # Only the exception class: connection errors can carry the endpoint and never the token.
        fault = Fault("UNAVAILABLE")
        fault.cause = cause_of(exc)
        raise fault from None

    text = "".join(block.text for block in result.content if getattr(block, "type", None) == "text")
    check(len(text) <= 262144, "SIZE")
    try:
        payload = json.loads(text)
    except ValueError:
        raise Fault("RESPONSE") from None
    check(isinstance(payload, dict), "RESPONSE")
    check(config.token not in json.dumps(payload), "REDACTED")
    return {"ok": payload.get("status") == "ok" and not result.is_error, "worker": payload}


async def dispatch(operation, *args):
    try:
        return await operation(*args)
    except Fault as fault:
        error = {"code": fault.code}
        if fault.code == "UNAVAILABLE":
            error["retry_after_ms"] = int(max(0.0, _blocked_until - time.monotonic()) * 1000)
            if getattr(fault, "cause", None):
                error["cause"] = fault.cause
            error["detail"] = "Worker MCP is unreachable; the internal route is cooling down. No order was sent."
        elif fault.code == "NOT_CONFIGURED":
            error["detail"] = "Set WORKER_MCP_URL and WORKER_MCP_TOKEN_FILE to enable worker delegation."
        else:
            error["detail"] = "The order was refused before it reached Worker MCP."
        return {"ok": False, "error": error}
