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
DATA_CLASSES = frozenset({"synthetic", "approved"})
FORMATS = frozenset({"text", "json"})
MAX_OUTPUT_TOKENS = 16384
DEFAULT_OUTPUT_TOKENS = 2000
DEFAULT_TIMEOUT_MS = 60000
REASONING_EFFORTS = frozenset({"none", "minimal", "low", "medium", "high", "max"})
_TOKEN = re.compile(r"[!-~]{16,512}")
_blocked_until = 0.0


class Fault(Exception):
    def __init__(self, code, worker_dispatch="not_sent", **constraints):
        super().__init__(code)
        self.code = code
        self.worker_dispatch = worker_dispatch
        self.constraints = constraints


def check(ok, code, worker_dispatch="not_sent", **constraints):
    if not ok:
        raise Fault(code, worker_dispatch, **constraints)


@dataclass(frozen=True)
class Limits:
    deadline: int
    max_timeout_ms: int
    max_output_tokens: int
    reasoning_efforts: tuple[str, ...]

    @property
    def default_timeout_ms(self):
        return min(DEFAULT_TIMEOUT_MS, self.max_timeout_ms)


@dataclass(frozen=True)
class Config:
    url: str
    token: str
    connect: float
    cooldown: float
    limits: Limits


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


def limits_from_env():
    deadline = _number("WORKER_MCP_DEADLINE_SECONDS", 240, 5, 600)
    max_timeout = _number("WORKER_MCP_MAX_TIMEOUT_MS", 210000, 1000, 580000)
    max_output = _number("WORKER_MCP_MAX_OUTPUT_TOKENS", MAX_OUTPUT_TOKENS, 1, MAX_OUTPUT_TOKENS)
    efforts = tuple(sorted({item.strip() for item in
                            os.environ.get("WORKER_MCP_REASONING_EFFORTS", "").split(",") if item.strip()}))
    check(set(efforts) <= REASONING_EFFORTS, "CONFIG")
    # Leave room for MCP setup and response handling beyond the worker timeout.
    return Limits(deadline, min(max_timeout, (deadline - 2) * 1000), max_output, efforts)


def advertised_schema(schema, upstream=None):
    try:
        limits = limits_from_env()
    except Fault:
        # A bad optional gateway setting must not break discovery of other tools.
        return schema
    props = {key: dict(value) for key, value in schema["properties"].items()}
    upstream = upstream or {}
    max_timeout = effective_max(upstream, "timeout_ms", limits.max_timeout_ms)
    max_output = effective_max(upstream, "max_output_tokens", limits.max_output_tokens)
    props["timeout_ms"].update(type="integer", minimum=1, maximum=max_timeout,
                               default=effective_default(upstream, "timeout_ms", limits.default_timeout_ms, max_timeout))
    props["timeout_ms"].pop("anyOf", None)
    props["max_output_tokens"].update(type="integer", minimum=1, maximum=max_output,
                                      default=effective_default(upstream, "max_output_tokens", DEFAULT_OUTPUT_TOKENS, max_output))
    props["max_output_tokens"].pop("anyOf", None)
    props["format"]["enum"] = sorted(FORMATS)
    # The gateway must never invent an explicit data class. Omission stays
    # implicit and is forwarded as omission; only an explicit caller value
    # reaches the Worker as an explicit class.
    if "data_class" in props:
        props["data_class"].pop("anyOf", None)
        props["data_class"].pop("default", None)
        props["data_class"].update(type="string", enum=sorted(DATA_CLASSES),
                                   description="Set explicitly for cloud orders; an omitted class stays implicit "
                                               "and never authorizes cloud processing.")
    if "cloud_allowed" in props:
        props["cloud_allowed"].update(description="Must be true for a cloud route; omission sends false.")
    props["task"].update(minLength=1, maxLength=TASK_BYTES, description="UTF-8 byte limit also applies.")
    props["context"].update(maxLength=CONTEXT_BYTES, description="UTF-8 byte limit also applies.")
    efforts = shared_efforts(limits, upstream)
    if efforts:
        props["reasoning_effort"] = {"type": "string", "enum": efforts,
                                      "description": "Omit to keep the provider setting."}
    else:
        props.pop("reasoning_effort", None)
    return {**schema, "properties": props}


def effective_max(properties, field, configured):
    prop = properties.get(field)
    bound = prop.get("maximum") if isinstance(prop, dict) else None
    return min(bound, configured) if type(bound) is int and bound > 0 else configured


def effective_default(properties, field, legacy, maximum):
    prop = properties.get(field)
    if isinstance(prop, dict):
        value, ceiling = prop.get("default"), prop.get("maximum")
        # A current worker publishes both as integers. Reject bools,
        # contradictory schemas and incomplete legacy metadata.
        if type(value) is int and type(ceiling) is int and 1 <= value <= ceiling:
            return min(value, maximum)
    return min(legacy, maximum)


def shared_efforts(limits, properties):
    prop = properties.get("reasoning_effort")
    upstream = prop.get("enum") if isinstance(prop, dict) else None
    return [effort for effort in limits.reasoning_efforts if isinstance(upstream, list) and effort in upstream]


async def upstream_properties(client):
    listing = await client.list_tools()
    for tool in listing.tools:
        if tool.name == TOOL:
            props = tool.input_schema.get("properties")
            return props if isinstance(props, dict) else {}
    return {}


async def discover_properties():
    # Discovery is optional and bounded independently of order execution.
    # An unavailable worker cannot take other CK tools offline.
    try:
        config = from_env()
        if config is None:
            return {}
        async with asyncio.timeout(2):
            headers = {"Authorization": "Bearer " + config.token}
            async with httpx2.AsyncClient(headers=headers, timeout=2, trust_env=False,
                                          follow_redirects=False) as http:
                transport = streamable_http_client(config.url, http_client=http)
                async with Client(transport, read_timeout_seconds=2) as upstream:
                    return await upstream_properties(upstream)
    except Exception:
        return {}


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
        connect=_number("WORKER_MCP_CONNECT_TIMEOUT_SECONDS", 3, 1, 30),
        cooldown=_number("WORKER_MCP_COOLDOWN_SECONDS", 30, 1, 600),
        limits=limits_from_env(),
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


async def execute(task, context, request_id, data_class, cloud_allowed, timeout_ms, max_output_tokens, format, fresh,
                  reasoning_effort=None):
    global _blocked_until
    config = from_env()
    check(config, "NOT_CONFIGURED")
    owner = actor.get()
    check(owner, "OAUTH")
    limits = config.limits
    check(0 < len(task.encode()) <= TASK_BYTES, "TASK_TOO_LARGE", field="task", minimum_bytes=1, maximum_bytes=TASK_BYTES)
    check(len(context.encode()) <= CONTEXT_BYTES, "CONTEXT_TOO_LARGE", field="context", maximum_bytes=CONTEXT_BYTES)
    check(data_class is None or (isinstance(data_class, str) and data_class in DATA_CLASSES), "DATA_CLASS",
          field="data_class",
          allowed=sorted(DATA_CLASSES))
    check(isinstance(cloud_allowed, bool), "CLOUD_ALLOWED", field="cloud_allowed")
    check(format in FORMATS, "FORMAT", field="format", allowed=sorted(FORMATS))
    check_budgets(timeout_ms, max_output_tokens, limits.max_timeout_ms, limits.max_output_tokens)
    if reasoning_effort is not None:
        check(reasoning_effort in limits.reasoning_efforts, "REASONING_EFFORT", field="reasoning_effort",
              allowed=list(limits.reasoning_efforts))
    if time.monotonic() < _blocked_until:
        raise Fault("UNAVAILABLE")

    order = {"request_id": "", "task": task, "cloud_allowed": cloud_allowed, "format": format}
    # Forward the data class only when the caller supplied it: the Worker must
    # be able to distinguish an explicit class from an omitted one for cloud
    # routes. A missing class is never replaced by a gateway default.
    if data_class is not None:
        order["data_class"] = data_class
    if context:
        order["context"] = context
    if reasoning_effort is not None:
        order["reasoning_effort"] = reasoning_effort

    headers = {"Authorization": "Bearer " + config.token}
    deadline = limits.deadline
    timeout = httpx2.Timeout(connect=config.connect, read=deadline, write=deadline, pool=config.connect)
    worker_dispatch = "not_sent"
    rejection = None
    timeout_scope = asyncio.timeout(deadline)
    try:
        async with timeout_scope:
            async with httpx2.AsyncClient(headers=headers, timeout=timeout, trust_env=False,
                                          follow_redirects=False) as client:
                transport = streamable_http_client(config.url, http_client=client)
                async with Client(transport, read_timeout_seconds=deadline) as upstream:
                    properties = await upstream_properties(upstream)
                    max_timeout = effective_max(properties, "timeout_ms", limits.max_timeout_ms)
                    max_output = effective_max(properties, "max_output_tokens", limits.max_output_tokens)
                    try:
                        check_budgets(timeout_ms, max_output_tokens, max_timeout, max_output)
                        if reasoning_effort is not None:
                            supported = shared_efforts(limits, properties)
                            check(reasoning_effort in supported, "REASONING_EFFORT",
                                  field="reasoning_effort", allowed=supported)
                    except Fault as fault:
                        # Exit the SDK task group normally. Exceptions crossing
                        # it can turn a local rejection into a transport fault.
                        rejection = fault
                    else:
                        legacy_timeout = min(limits.default_timeout_ms, max_timeout)
                        order["timeout_ms"] = (effective_default(properties, "timeout_ms", legacy_timeout, max_timeout)
                                               if timeout_ms is None else timeout_ms)
                        order["max_output_tokens"] = (effective_default(properties, "max_output_tokens",
                                                                      DEFAULT_OUTPUT_TOKENS, max_output)
                                                      if max_output_tokens is None else max_output_tokens)
                        # Reuse the pre-upgrade identity for omitted values.
                        # Worker compares the actual normalized order with
                        # its ledger. Changed defaults must not cause a resend.
                        identity = order.copy()
                        if data_class is None:
                            # Worker normalizes an omitted class to synthetic
                            # without marking it explicit. Keep the historical
                            # replay identity of orders sent before the
                            # gateway stopped defaulting the field.
                            identity["data_class"] = "synthetic"
                        if timeout_ms is None:
                            identity["timeout_ms"] = legacy_timeout
                        if max_output_tokens is None:
                            identity["max_output_tokens"] = min(DEFAULT_OUTPUT_TOKENS, max_output)
                        order["request_id"] = order_id(owner, request_id, fresh, identity)
                        worker_dispatch = "possibly_sent"
                        # The high-level SDK can issue follow-up calls for
                        # inputRequired. Delegation has exactly one attempt.
                        result = await upstream.session.call_tool(TOOL, order)
    except TimeoutError:
        # An order that ran out of time stays unresolved upstream; only Worker MCP settles it.
        raise Fault("TIMEOUT", worker_dispatch) from None
    except Exception as exc:
        if timeout_scope.expired():
            # The SDK can surface a transport error while it unwinds the
            # deadline cancellation. The deadline still expired, so classify
            # the call as a timeout with the same dispatch uncertainty.
            raise Fault("TIMEOUT", worker_dispatch) from None
        _blocked_until = time.monotonic() + config.cooldown
        # Only the exception class: connection errors can carry the endpoint and never the token.
        fault = Fault("UNAVAILABLE", worker_dispatch)
        fault.cause = cause_of(exc)
        raise fault from None
    if rejection is not None:
        raise rejection

    text = "".join(block.text for block in result.content if getattr(block, "type", None) == "text")
    check(len(text) <= 262144, "SIZE", "sent")
    try:
        payload = json.loads(text)
    except ValueError:
        raise Fault("RESPONSE", "sent") from None
    check(isinstance(payload, dict), "RESPONSE", "sent")
    check(config.token not in json.dumps(payload), "REDACTED", "sent")
    if payload.get("status") == "ok" and (
        payload.get("result_status") != "complete" or payload.get("finish_reason") != "stop"
    ):
        # A v0.0.4 worker advertised partial results as successes.
        warnings = payload.get("uncertainties")
        truncated = payload.get("finish_reason") == "length" or (
            isinstance(warnings, list) and "output truncated at max_output_tokens" in warnings
        )
        payload.pop("result", None)
        payload.update(
            status="error",
            result_status="truncated" if truncated else "unconfirmed",
            error={"code": "OUTPUT_TRUNCATED" if truncated else "OUTPUT_UNCONFIRMED", "scope": "result"},
        )
        if truncated:
            payload["finish_reason"] = "length"
    return {"ok": payload.get("status") == "ok" and not result.is_error, "worker": payload}


def check_budgets(timeout_ms, max_output_tokens, max_timeout, max_output):
    check(timeout_ms is None or 1 <= timeout_ms <= max_timeout, "TIMEOUT_LIMIT", field="timeout_ms",
          minimum=1, maximum=max_timeout)
    check(max_output_tokens is None or 1 <= max_output_tokens <= max_output, "OUTPUT_LIMIT",
          field="max_output_tokens", minimum=1, maximum=max_output)


async def dispatch(operation, *args):
    try:
        return await operation(*args)
    except Fault as fault:
        error = {"code": fault.code, "worker_dispatch": fault.worker_dispatch, **fault.constraints}
        if fault.code == "UNAVAILABLE":
            error["retry_after_ms"] = int(max(0.0, _blocked_until - time.monotonic()) * 1000)
            if getattr(fault, "cause", None):
                error["cause"] = fault.cause
            if fault.worker_dispatch == "possibly_sent":
                error["detail"] = ("Worker MCP is unavailable after the order was started; the internal route is "
                                   "cooling down. The order may have reached Worker MCP, so do not resend it "
                                   "automatically.")
            else:
                error["detail"] = "Worker MCP is unavailable; the internal route is cooling down."
        elif fault.code == "NOT_CONFIGURED":
            error["detail"] = "Set WORKER_MCP_URL and WORKER_MCP_TOKEN_FILE to enable worker delegation."
        elif fault.worker_dispatch == "not_sent":
            error["detail"] = "The order was refused before it reached Worker MCP."
        elif fault.worker_dispatch == "possibly_sent":
            error["detail"] = "Worker MCP may have received the order. Do not resend it automatically."
        else:
            error["detail"] = "Worker MCP replied, but the gateway could not use the reply."
        return {"ok": False, "error": error}
