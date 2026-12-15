"""Slim, security-hardened HTTP RPC client for OpenClaw's bundled admin-http-rpc plugin.

Targets OpenClaw v2026.10.8 POST /api/v1/admin/rpc over private LAN/Docker networks only.
Uses existing httpx with zero additional dependencies. Never logs or returns secrets.
"""
import asyncio
from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit
import uuid
import weakref
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

import httpx

READ_METHODS = frozenset({
    "health",
    "status",
    "cron.status",
    "cron.list",
    "cron.get",
    "cron.runs",
    "agents.list",
})
WRITE_METHODS = frozenset({
    "cron.add",
    "cron.update",
    "cron.remove",
    "cron.run",
})
ALLOWED_METHODS = READ_METHODS | WRITE_METHODS

ALLOWED_SCHEDULE_KINDS = frozenset({"at", "every", "cron"})
ALLOWED_PAYLOAD_KINDS = frozenset({"agentTurn", "systemEvent"})
ALLOWED_SESSION_TARGETS = frozenset({"main", "isolated", "current"})
SESSION_TARGET_PREFIX_RE = re.compile(r"^session:[A-Za-z0-9_.:-]{1,128}$")
ALLOWED_WAKE_MODES = frozenset({"next-heartbeat", "now"})
ALLOWED_RUN_MODES = frozenset({"due", "force", "if-enabled"})
ALLOWED_ENABLED_FILTERS = frozenset({"all", "enabled", "disabled"})
ALLOWED_RUN_STATUS_FILTERS = frozenset({"all", "ok", "error", "skipped"})
FORBIDDEN_TOOLS_ALLOW = frozenset({
    "exec", "spawn", "shell", "fs_write", "fs_delete", "fs_move",
    "apply_patch", "sessions_spawn", "sessions_send", "cron", "gateway", "nodes",
})
JOB_ID_RE = re.compile(r"^[^/\\\x00-\x1f]{1,200}$")
TELEGRAM_PRIVATE_CHAT_RE = re.compile(r"^\d{5,20}$")
TELEGRAM_SUPERGROUP_RE = re.compile(r"^-100\d{5,20}$")
TELEGRAM_TOPIC_ADDRESS_RE = re.compile(r"^(?:telegram:)?(-100\d{5,20}):topic:(\d{1,10})$")
TELEGRAM_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
IANA_TZ_RE = re.compile(r"^(?:UTC|GMT|Etc/GMT(?:[+-]\d{1,2})?|[A-Za-z_]+(?:/[A-Za-z0-9_+-]+){1,2})$")
_AVAILABLE_TZS = available_timezones()
DECLARATION_KEY_RE = re.compile(r"^\S.{0,199}$")
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_DATE_TIMESTAMP_MS = 8_640_000_000_000_000
MAX_WAIT_TIMEOUT_MS = 60_000
MAX_MESSAGE_CHARS = 16_000

_http_clients: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] = weakref.WeakKeyDictionary()


def _shared_http_client() -> httpx.AsyncClient:
    loop = asyncio.get_running_loop()
    client = _http_clients.get(loop)
    if client is None or client.is_closed:
        client = httpx.AsyncClient(trust_env=False, follow_redirects=False)
        _http_clients[loop] = client
    return client


async def close_shared_clients() -> None:
    loop = asyncio.get_running_loop()
    client = _http_clients.pop(loop, None)
    if client is not None and not client.is_closed:
        await client.aclose()


class OpenClawError(Exception):
    """Sanitized OpenClaw error; never retains credentials or raw upstream secrets."""

    def __init__(self, code: str, message: str, *, status: int | None = None, retry_after_ms: int | None = None):
        self.code = code
        self.message = message
        self.status = status
        self.retry_after_ms = retry_after_ms
        super().__init__(f"{code}: {message}")

    def as_dict(self) -> dict[str, Any]:
        err: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.status is not None:
            err["http_status"] = self.status
        if self.retry_after_ms is not None:
            err["retry_after_ms"] = self.retry_after_ms
        return {"ok": False, "error": err}


def redact(value: Any, secret: str) -> Any:
    if not secret:
        return value
    if isinstance(value, str):
        return value.replace(secret, "[REDACTED]")
    if isinstance(value, list):
        return [redact(item, secret) for item in value]
    if isinstance(value, dict):
        return {redact(k, secret): redact(v, secret) for k, v in value.items()}
    return value


def _secret_env(name: str) -> str:
    filename = os.getenv(name + "_FILE", "").strip()
    if filename:
        try:
            return Path(filename).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise OpenClawError("OPENCLAW_CONFIG_ERROR", f"Could not read {name}_FILE.") from exc
    return os.getenv(name, "").strip()


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    value = raw.strip().lower()
    if value not in ("true", "false"):
        raise OpenClawError("OPENCLAW_CONFIG_ERROR", f"{name} must be true or false.")
    return value == "true"


def _csv_env(name: str) -> frozenset[str]:
    raw = os.getenv(name, "")
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


def _normalize_private_rpc_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url or len(url) > 2048 or any(ord(c) <= 32 for c in url):
        raise OpenClawError("OPENCLAW_CONFIG_ERROR", "OPENCLAW_URL is invalid.")
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    if (parsed.scheme not in ("http", "https") or not host
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment):
        raise OpenClawError("OPENCLAW_CONFIG_ERROR", "OPENCLAW_URL must be a plain private http(s) URL.")
    # Require a private/loopback IP or internal single-label Docker service host.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if "." in host and not host.endswith((".local", ".internal", ".localhost")):
            raise OpenClawError("OPENCLAW_CONFIG_ERROR", "OPENCLAW_URL must point to a private network host.") from None
    else:
        if not (ip.is_private or ip.is_loopback):
            raise OpenClawError("OPENCLAW_CONFIG_ERROR", "OPENCLAW_URL must point to a private or loopback IP.")
    path = parsed.path.rstrip("/")
    if not path:
        path = "/api/v1/admin/rpc"
    elif path != "/api/v1/admin/rpc":
        raise OpenClawError("OPENCLAW_CONFIG_ERROR", "OPENCLAW_URL path must be empty or /api/v1/admin/rpc.")
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


@dataclass(frozen=True)
class TelegramTopicEntry:
    id: str
    name: str
    group_id: str
    group_name: str
    chat_id: str
    thread_id: int
    enabled: bool
    is_general: bool = False

    @property
    def canonical_to(self) -> str:
        return f"{self.chat_id}:topic:{self.thread_id}"


@dataclass(frozen=True)
class TelegramTopicsRegistry:
    by_id: dict[str, TelegramTopicEntry] = field(default_factory=dict)
    by_chat_thread: dict[tuple[str, int], TelegramTopicEntry] = field(default_factory=dict)
    configured: bool = False

    @classmethod
    def from_file(cls, path_str: str) -> "TelegramTopicsRegistry":
        if not path_str:
            return cls()
        p = Path(path_str)
        if not p.is_file() or p.is_symlink():
            return cls()
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            raise OpenClawError("OPENCLAW_CONFIG_ERROR", f"Failed to parse OPENCLAW_TELEGRAM_TOPICS_FILE: {type(exc).__name__}") from exc
        if not isinstance(data, dict) or data.get("schemaVersion") != 1 or not isinstance(data.get("groups"), list):
            raise OpenClawError("OPENCLAW_CONFIG_ERROR", "Invalid telegram-topics registry structure.")
        by_id: dict[str, TelegramTopicEntry] = {}
        by_ct: dict[tuple[str, int], TelegramTopicEntry] = {}
        for g in data["groups"]:
            if not isinstance(g, dict):
                continue
            gid = str(g.get("id") or "").strip()
            gname = str(g.get("name") or gid).strip()
            chat_id = str(g.get("chatId") or "").strip()
            g_enabled = bool(g.get("enabled", True))
            if not TELEGRAM_SUPERGROUP_RE.fullmatch(chat_id):
                continue
            for t in g.get("topics") or []:
                if not isinstance(t, dict):
                    continue
                tid_slug = str(t.get("id") or "").strip()
                tname = str(t.get("name") or tid_slug).strip()
                thread_id = t.get("threadId")
                if not TELEGRAM_SLUG_RE.fullmatch(tid_slug) or type(thread_id) is not int or thread_id < 1:
                    continue
                entry = TelegramTopicEntry(
                    id=tid_slug,
                    name=tname,
                    group_id=gid,
                    group_name=gname,
                    chat_id=chat_id,
                    thread_id=thread_id,
                    enabled=g_enabled and bool(t.get("enabled", True)),
                    is_general=bool(t.get("isGeneral", False)),
                )
                by_id[tid_slug] = entry
                by_ct[(chat_id, thread_id)] = entry
        return cls(by_id=by_id, by_chat_thread=by_ct, configured=True)


@dataclass(frozen=True)
class OpenClawConfig:
    rpc_url: str
    token: str = field(repr=False)
    allow_write: bool = False
    allowed_telegram_chat_ids: frozenset[str] = frozenset()
    allowed_agents: frozenset[str] = frozenset()
    timeout_seconds: float = 20.0
    telegram_topics: TelegramTopicsRegistry = field(default_factory=TelegramTopicsRegistry)
    cron_tools: frozenset[str] = frozenset({"session_status"})

    @classmethod
    def from_env(cls) -> "OpenClawConfig":
        raw_url = os.getenv("OPENCLAW_URL", "").strip()
        token = _secret_env("OPENCLAW_GATEWAY_TOKEN")
        if not raw_url or not token:
            raise OpenClawError(
                "OPENCLAW_NOT_CONFIGURED",
                "OpenClaw integration is not configured (OPENCLAW_URL and OPENCLAW_GATEWAY_TOKEN required).",
            )
        if any(ord(c) < 32 or ord(c) > 126 for c in token):
            raise OpenClawError("OPENCLAW_CONFIG_ERROR", "OPENCLAW_GATEWAY_TOKEN contains invalid characters.")
        try:
            timeout = float(os.getenv("OPENCLAW_TIMEOUT_SECONDS", "20"))
            if not 1.0 <= timeout <= 120.0:
                raise ValueError()
        except ValueError:
            raise OpenClawError("OPENCLAW_CONFIG_ERROR", "OPENCLAW_TIMEOUT_SECONDS must be between 1 and 120.") from None
        topics_file = os.getenv("OPENCLAW_TELEGRAM_TOPICS_FILE", "").strip()
        return cls(
            rpc_url=_normalize_private_rpc_url(raw_url),
            token=token,
            allow_write=_bool_env("OPENCLAW_ALLOW_WRITE", False),
            allowed_telegram_chat_ids=frozenset(
                item.removeprefix("telegram:") for item in _csv_env("OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS")
            ),
            allowed_agents=_csv_env("OPENCLAW_ALLOWED_AGENTS"),
            cron_tools=_csv_env("OPENCLAW_ALLOWED_CRON_TOOLS") | {"session_status"},
            timeout_seconds=timeout,
            telegram_topics=TelegramTopicsRegistry.from_file(topics_file),
        )


def _check_non_empty_str(value: Any, name: str, max_len: int = 200) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"{name} must be a non-empty string (max {max_len} chars).")
    return value.strip()


def _check_job_id(job_id: Any) -> str:
    if not isinstance(job_id, str) or not JOB_ID_RE.fullmatch(job_id.strip()):
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "job_id must be a valid non-empty job identifier.")
    return job_id.strip()


def _check_agent_id(agent_id: Any, config: OpenClawConfig) -> str | None:
    if agent_id is None:
        if config.allowed_agents:
            raise OpenClawError(
                "OPENCLAW_AGENT_DENIED",
                "agent_id is required when OPENCLAW_ALLOWED_AGENTS is configured.",
            )
        return None
    cleaned = _check_non_empty_str(agent_id, "agent_id", 128)
    if config.allowed_agents and cleaned not in config.allowed_agents:
        raise OpenClawError("OPENCLAW_AGENT_DENIED", f"Agent '{cleaned}' is not in OPENCLAW_ALLOWED_AGENTS.")
    return cleaned


def _validate_schedule(schedule: Any) -> dict[str, Any]:
    if not isinstance(schedule, dict):
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "schedule must be an object.")
    kind = schedule.get("kind")
    if kind not in ALLOWED_SCHEDULE_KINDS:
        raise OpenClawError(
            "OPENCLAW_POLICY_DENIED",
            "Only schedule kinds 'at', 'every', and 'cron' are allowed (no on-exit/stream).",
        )
    if kind == "at":
        extra = set(schedule) - {"kind", "at"}
        if extra:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"Unsupported schedule fields: {sorted(extra)}")
        return {"kind": "at", "at": _check_non_empty_str(schedule.get("at"), "schedule.at", 64)}
    if kind == "every":
        extra = set(schedule) - {"kind", "everyMs", "anchorMs"}
        if extra:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"Unsupported schedule fields: {sorted(extra)}")
        every_ms = schedule.get("everyMs")
        if type(every_ms) is not int or not 1 <= every_ms <= MAX_DATE_TIMESTAMP_MS:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "schedule.everyMs must be a positive integer.")
        out: dict[str, Any] = {"kind": "every", "everyMs": every_ms}
        if "anchorMs" in schedule and schedule["anchorMs"] is not None:
            anchor = schedule["anchorMs"]
            if type(anchor) is not int or not 0 <= anchor <= MAX_DATE_TIMESTAMP_MS:
                raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "schedule.anchorMs must be a non-negative integer.")
            out["anchorMs"] = anchor
        return out
    # kind == "cron"
    extra = set(schedule) - {"kind", "expr", "tz", "staggerMs"}
    if extra:
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"Unsupported schedule fields: {sorted(extra)}")
    expr = _check_non_empty_str(schedule.get("expr"), "schedule.expr", 128)
    if any(ord(c) < 32 for c in expr) or not 5 <= len(expr.split()) <= 6:
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "schedule.expr must be a valid 5- or 6-field cron expression.")
    out = {"kind": "cron", "expr": expr}
    if "tz" in schedule and schedule["tz"] is not None:
        tz = _check_non_empty_str(schedule["tz"], "schedule.tz", 64)
        if not IANA_TZ_RE.fullmatch(tz):
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"Invalid IANA timezone format: {tz}")
        if _AVAILABLE_TZS:
            try:
                ZoneInfo(tz)
            except ZoneInfoNotFoundError:
                raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"Unknown IANA timezone: {tz}") from None
        out["tz"] = tz
    if "staggerMs" in schedule and schedule["staggerMs"] is not None:
        stagger = schedule["staggerMs"]
        if type(stagger) is not int or not 0 <= stagger <= MAX_DATE_TIMESTAMP_MS:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "schedule.staggerMs must be a non-negative integer.")
        out["staggerMs"] = stagger
    return out


def _validate_tools_allow(tools_allow: Any) -> list[str]:
    if not isinstance(tools_allow, list) or len(tools_allow) > 50 or not all(isinstance(t, str) and t.strip() for t in tools_allow):
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "payload.toolsAllow must be a list of tool names.")
    cleaned = [t.strip() for t in tools_allow]
    blocked = sorted(t for t in cleaned if t.lower() in FORBIDDEN_TOOLS_ALLOW or (t != "*" and not re.fullmatch(r"[a-z0-9_-]+", t)))
    if blocked:
        raise OpenClawError("OPENCLAW_POLICY_DENIED", f"Forbidden tools in payload.toolsAllow: {blocked}")
    return cleaned


def _validate_payload(payload: Any, *, allow_server_fields: bool = False) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "payload must be an object.")
    kind = payload.get("kind")
    if kind not in ALLOWED_PAYLOAD_KINDS:
        raise OpenClawError(
            "OPENCLAW_POLICY_DENIED",
            "Only payload kinds 'agentTurn' and 'systemEvent' are allowed (no command/script/shell).",
        )
    server_fields = {"toolsAllowIsDefault"} if allow_server_fields else set()
    if kind == "systemEvent":
        extra = set(payload) - ({"kind", "text", "toolsAllow"} | server_fields)
        if extra:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"Unsupported systemEvent payload fields: {sorted(extra)}")
        out: dict[str, Any] = {"kind": "systemEvent", "text": _check_non_empty_str(payload.get("text"), "payload.text", MAX_MESSAGE_CHARS)}
        if payload.get("toolsAllow") is not None:
            out["toolsAllow"] = _validate_tools_allow(payload["toolsAllow"])
        return out
    # kind == "agentTurn"
    allowed_fields = {
        "kind", "message", "model", "fallbacks", "thinking",
        "timeoutSeconds", "lightContext", "toolsAllow", "allowUnsafeExternalContent",
    } | server_fields
    extra = set(payload) - allowed_fields
    if extra:
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"Unsupported agentTurn payload fields: {sorted(extra)}")
    if payload.get("allowUnsafeExternalContent") is True:
        raise OpenClawError("OPENCLAW_POLICY_DENIED", "payload.allowUnsafeExternalContent=true is not permitted.")
    out = {"kind": "agentTurn", "message": _check_non_empty_str(payload.get("message"), "payload.message", MAX_MESSAGE_CHARS)}
    if payload.get("model") is not None:
        out["model"] = _check_non_empty_str(payload["model"], "payload.model", 200)
    if payload.get("fallbacks") is not None:
        fb = payload["fallbacks"]
        if not isinstance(fb, list) or len(fb) > 10 or not all(isinstance(x, str) and x.strip() for x in fb):
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "payload.fallbacks must be a list of up to 10 model strings.")
        out["fallbacks"] = [x.strip() for x in fb]
    if payload.get("thinking") is not None:
        out["thinking"] = _check_non_empty_str(payload["thinking"], "payload.thinking", 64)
    if payload.get("timeoutSeconds") is not None:
        ts = payload["timeoutSeconds"]
        if not isinstance(ts, (int, float)) or isinstance(ts, bool) or not 0 <= ts <= 3600:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "payload.timeoutSeconds must be between 0 and 3600.")
        out["timeoutSeconds"] = ts
    if payload.get("lightContext") is not None:
        if type(payload["lightContext"]) is not bool:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "payload.lightContext must be a boolean.")
        out["lightContext"] = payload["lightContext"]
    if payload.get("toolsAllow") is not None:
        out["toolsAllow"] = _validate_tools_allow(payload["toolsAllow"])
    return out


def _normalize_thread_id(raw_tid: Any, field_name: str) -> int | None:
    if raw_tid is None:
        return None
    if type(raw_tid) is int:
        if 1 <= raw_tid <= 2_147_483_647:
            return raw_tid
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"{field_name} must be a positive integer.")
    if isinstance(raw_tid, str) and re.fullmatch(r"\d{1,10}", raw_tid.strip()):
        val = int(raw_tid.strip())
        if 1 <= val <= 2_147_483_647:
            return val
    raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"{field_name} must be a positive integer.")


def _validate_telegram_target(
    channel: Any,
    to: Any,
    config: OpenClawConfig,
    field_prefix: str,
    *,
    thread_id: Any = None,
    logical_target: Any = None,
) -> tuple[str, str]:
    if not config.allowed_telegram_chat_ids:
        raise OpenClawError(
            "OPENCLAW_DELIVERY_DENIED",
            f"External delivery ({field_prefix}) is refused because OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS is empty.",
        )
    if channel != "telegram":
        raise OpenClawError(
            "OPENCLAW_DELIVERY_DENIED",
            f"Only channel='telegram' is allowed for {field_prefix} (no 'last' or other channels).",
        )

    explicit_tid = _normalize_thread_id(thread_id, f"{field_prefix}.threadId")
    raw_input = logical_target if (logical_target is not None and to is None) else to
    raw = _check_non_empty_str(raw_input, f"{field_prefix}.to", 128)
    if any(ord(c) <= 32 for c in raw):
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"{field_prefix}.to must not contain whitespace or control characters.")

    # 1. Logical topic ID lookup (e.g. "portfolio" or "topic:portfolio")
    slug_candidate = raw.removeprefix("topic:")
    if TELEGRAM_SLUG_RE.fullmatch(slug_candidate) and not slug_candidate.isdigit():
        if not config.telegram_topics.configured:
            raise OpenClawError(
                "OPENCLAW_DELIVERY_DENIED",
                f"Logical topic '{slug_candidate}' cannot be resolved because OPENCLAW_TELEGRAM_TOPICS_FILE is not configured.",
            )
        entry = config.telegram_topics.by_id.get(slug_candidate)
        if entry is None:
            raise OpenClawError("OPENCLAW_DELIVERY_DENIED", f"Unknown Telegram topic '{slug_candidate}'.")
        if not entry.enabled:
            raise OpenClawError("OPENCLAW_DELIVERY_DENIED", f"Telegram topic '{slug_candidate}' is disabled.")
        if entry.chat_id not in config.allowed_telegram_chat_ids:
            raise OpenClawError(
                "OPENCLAW_DELIVERY_DENIED",
                f"Group for topic '{slug_candidate}' is not in OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS.",
            )
        if explicit_tid is not None and explicit_tid != entry.thread_id:
            raise OpenClawError(
                "OPENCLAW_INVALID_ARGUMENT",
                f"{field_prefix}.threadId conflicts with registered topic '{slug_candidate}'.",
            )
        return "telegram", entry.canonical_to

    # 2. Explicit topic address "<chatId>:topic:<threadId>" (or "telegram:<chatId>:topic:<threadId>")
    m_topic = TELEGRAM_TOPIC_ADDRESS_RE.fullmatch(raw)
    if m_topic:
        chat_id = m_topic.group(1)
        parsed_tid = _normalize_thread_id(m_topic.group(2), f"{field_prefix}.to")
        assert parsed_tid is not None
        if explicit_tid is not None and explicit_tid != parsed_tid:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"{field_prefix}.threadId conflicts with topic ID in {field_prefix}.to.")
        if chat_id not in config.allowed_telegram_chat_ids:
            raise OpenClawError("OPENCLAW_DELIVERY_DENIED", f"Target supergroup is not in OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS ({field_prefix}.to).")
        if config.telegram_topics.configured:
            entry = config.telegram_topics.by_chat_thread.get((chat_id, parsed_tid))
            if entry is None:
                raise OpenClawError("OPENCLAW_DELIVERY_DENIED", f"Target topic {parsed_tid} is not registered in telegram-topics.config.")
            if not entry.enabled:
                raise OpenClawError("OPENCLAW_DELIVERY_DENIED", f"Target topic '{entry.id}' is disabled.")
        return "telegram", f"{chat_id}:topic:{parsed_tid}"

    # 3. Bare supergroup ID ("-100..." or "telegram:-100...") with explicit threadId
    stripped = raw.removeprefix("telegram:")
    if TELEGRAM_SUPERGROUP_RE.fullmatch(stripped):
        if stripped not in config.allowed_telegram_chat_ids:
            raise OpenClawError("OPENCLAW_DELIVERY_DENIED", f"Target supergroup is not in OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS ({field_prefix}.to).")
        if explicit_tid is None:
            raise OpenClawError(
                "OPENCLAW_DELIVERY_DENIED",
                f"Supergroup delivery ({field_prefix}) requires an explicit topic/threadId (no unrouted group broadcasts).",
            )
        if config.telegram_topics.configured:
            entry = config.telegram_topics.by_chat_thread.get((stripped, explicit_tid))
            if entry is None:
                raise OpenClawError("OPENCLAW_DELIVERY_DENIED", f"Target topic {explicit_tid} is not registered in telegram-topics.config.")
            if not entry.enabled:
                raise OpenClawError("OPENCLAW_DELIVERY_DENIED", f"Target topic '{entry.id}' is disabled.")
        return "telegram", f"{stripped}:topic:{explicit_tid}"

    # 4. Legacy private DM chat ID ("<digits>" or "telegram:<digits>")
    if TELEGRAM_PRIVATE_CHAT_RE.fullmatch(stripped):
        if explicit_tid is not None:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"Private DM target ({field_prefix}) cannot specify threadId.")
        if stripped not in config.allowed_telegram_chat_ids:
            raise OpenClawError("OPENCLAW_DELIVERY_DENIED", f"Target chat ID is not in OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS ({field_prefix}.to).")
        return "telegram", stripped

    raise OpenClawError(
        "OPENCLAW_DELIVERY_DENIED",
        f"Invalid or unauthorized Telegram target format ({field_prefix}.to).",
    )


def _enrich_delivery_metadata(delivery: Any, config: OpenClawConfig) -> Any:
    """Attach additive, backwards-compatible topic/target metadata to a job's delivery object."""
    if not isinstance(delivery, dict) or delivery.get("mode") != "announce" or delivery.get("channel") != "telegram":
        return delivery
    out = dict(delivery)
    raw_to = str(delivery.get("to") or "").strip()
    m_topic = TELEGRAM_TOPIC_ADDRESS_RE.fullmatch(raw_to)
    if m_topic:
        chat_id = m_topic.group(1)
        tid = int(m_topic.group(2))
        entry = config.telegram_topics.by_chat_thread.get((chat_id, tid))
        in_allowlist = chat_id in config.allowed_telegram_chat_ids
        if entry is not None:
            out["target"] = entry.id
            out["groupId"] = entry.group_id
            out["groupName"] = entry.group_name
            out["topicName"] = entry.name
            out["threadId"] = entry.thread_id
            out["targetValid"] = bool(in_allowlist and entry.enabled)
        else:
            out["target"] = None
            out["threadId"] = tid
            out["targetValid"] = bool(in_allowlist and not config.telegram_topics.configured)
        return out

    stripped = raw_to.removeprefix("telegram:")
    if TELEGRAM_PRIVATE_CHAT_RE.fullmatch(stripped):
        out["target"] = "private-dm"
        out["targetValid"] = stripped in config.allowed_telegram_chat_ids
        return out

    out["target"] = None
    out["targetValid"] = False
    return out


def _enrich_job(job: Any, config: OpenClawConfig) -> Any:
    if not isinstance(job, dict):
        return job
    if isinstance(job.get("delivery"), dict):
        copy = dict(job)
        copy["delivery"] = _enrich_delivery_metadata(job["delivery"], config)
        return copy
    return job


def _validate_delivery(delivery: Any, config: OpenClawConfig, *, allow_server_fields: bool = False) -> dict[str, Any]:
    if delivery is None:
        return {"mode": "none"}
    if not isinstance(delivery, dict):
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "delivery must be an object.")
    mode = delivery.get("mode")
    if mode == "none":
        extra = {k for k, v in delivery.items() if k != "mode" and (not allow_server_fields or v is not None)}
        if allow_server_fields:
            extra -= {"bestEffort"}
        if extra:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"delivery with mode='none' must not set {sorted(extra)}.")
        return {"mode": "none"}
    if mode != "announce":
        raise OpenClawError("OPENCLAW_DELIVERY_DENIED", "Only delivery modes 'none' and 'announce' (telegram) are allowed.")
    allowed_fields = {"mode", "channel", "to", "target", "accountId", "threadId", "bestEffort", "failureDestination"}
    if allow_server_fields:
        allowed_fields |= {"groupId", "groupName", "topicName", "targetValid"}
    extra = set(delivery) - allowed_fields
    if extra:
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"Unsupported delivery fields: {sorted(extra)}")
    channel, target = _validate_telegram_target(
        delivery.get("channel"),
        delivery.get("to"),
        config,
        "delivery",
        thread_id=delivery.get("threadId"),
        logical_target=delivery.get("target"),
    )
    out: dict[str, Any] = {"mode": "announce", "channel": channel, "to": target}
    if delivery.get("accountId") is not None:
        out["accountId"] = _check_non_empty_str(delivery["accountId"], "delivery.accountId", 128)
    if delivery.get("bestEffort") is not None:
        if type(delivery["bestEffort"]) is not bool:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "delivery.bestEffort must be a boolean.")
        out["bestEffort"] = delivery["bestEffort"]
    if delivery.get("failureDestination") is not None:
        fd = delivery["failureDestination"]
        if not isinstance(fd, dict):
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "delivery.failureDestination must be an object.")
        if fd.get("mode") not in (None, "announce"):
            raise OpenClawError("OPENCLAW_DELIVERY_DENIED", "failureDestination webhook mode is not allowed.")
        f_ch, f_to = _validate_telegram_target(
            fd.get("channel"),
            fd.get("to"),
            config,
            "delivery.failureDestination",
            thread_id=fd.get("threadId"),
            logical_target=fd.get("target"),
        )
        out["failureDestination"] = {"mode": "announce", "channel": f_ch, "to": f_to}
    return out


def _validate_failure_alert(failure_alert: Any, config: OpenClawConfig) -> dict[str, Any] | bool | None:
    if failure_alert is None or failure_alert is False:
        return failure_alert
    if not isinstance(failure_alert, dict):
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "failureAlert must be false or an object.")
    allowed = {"after", "channel", "to", "cooldownMs", "includeSkipped", "mode", "accountId"}
    extra = set(failure_alert) - allowed
    if extra:
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"Unsupported failureAlert fields: {sorted(extra)}")
    if failure_alert.get("mode") not in (None, "announce"):
        raise OpenClawError("OPENCLAW_DELIVERY_DENIED", "failureAlert webhook mode is not allowed.")
    ch, target = _validate_telegram_target(failure_alert.get("channel"), failure_alert.get("to"), config, "failureAlert")
    out: dict[str, Any] = {"mode": "announce", "channel": ch, "to": target}
    if failure_alert.get("after") is not None:
        if type(failure_alert["after"]) is not int or failure_alert["after"] < 1:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "failureAlert.after must be >= 1.")
        out["after"] = failure_alert["after"]
    if failure_alert.get("cooldownMs") is not None:
        if type(failure_alert["cooldownMs"]) is not int or failure_alert["cooldownMs"] < 0:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "failureAlert.cooldownMs must be >= 0.")
        out["cooldownMs"] = failure_alert["cooldownMs"]
    if failure_alert.get("includeSkipped") is not None:
        if type(failure_alert["includeSkipped"]) is not bool:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "failureAlert.includeSkipped must be a boolean.")
        out["includeSkipped"] = failure_alert["includeSkipped"]
    if failure_alert.get("accountId") is not None:
        out["accountId"] = _check_non_empty_str(failure_alert["accountId"], "failureAlert.accountId", 128)
    return out


def _validate_session_target(value: Any) -> str:
    if not isinstance(value, str) or (value not in ALLOWED_SESSION_TARGETS and not SESSION_TARGET_PREFIX_RE.fullmatch(value)):
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "session_target must be 'main', 'isolated', 'current', or 'session:<id>'.")
    return value


def _validate_wake_mode(value: Any) -> str:
    if value not in ALLOWED_WAKE_MODES:
        raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "wake_mode must be 'now' or 'next-heartbeat'.")
    return value


def _validate_full_job(job: dict[str, Any], config: OpenClawConfig) -> None:
    """Validate a complete job definition (new, post-patch, or existing before manual run)."""
    if job.get("trigger") is not None:
        raise OpenClawError("OPENCLAW_POLICY_DENIED", "Cron trigger scripts are not permitted.")
    _validate_schedule(job.get("schedule"))
    if job.get("payload") == {"kind":"heartbeat"}:
        if job.get("sessionTarget") != "main":
            raise OpenClawError("OPENCLAW_POLICY_DENIED","Invalid heartbeat target.")
    else:
        _validate_payload(job.get("payload"), allow_server_fields=True)
    _validate_session_target(job.get("sessionTarget"))
    if (job["payload"]["kind"]=="agentTurn") == (job["sessionTarget"]=="main"):
        raise OpenClawError("OPENCLAW_POLICY_DENIED","Payload and session target are incompatible.")
    _validate_wake_mode(job.get("wakeMode"))
    _check_agent_id(job.get("agentId"), config)
    delivery = job.get("delivery")
    if delivery is None:
        # Existing jobs without explicit delivery on isolated sessions can implicitly announce to 'last'.
        if job.get("sessionTarget") != "main" and not config.allowed_telegram_chat_ids:
            raise OpenClawError(
                "OPENCLAW_DELIVERY_DENIED",
                "Job omits explicit delivery policy; external delivery is not authorized.",
            )
    else:
        _validate_delivery(delivery, config, allow_server_fields=True)
    if job.get("failureAlert") is not None:
        _validate_failure_alert(job.get("failureAlert"), config)


def _merge_job_patch(existing: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """Build the resulting full job after applying a CronJobPatch for pre-write validation."""
    merged = deepcopy(existing)
    for key, value in patch.items():
        if key == "payload" and isinstance(value, dict) and isinstance(merged.get("payload"), dict):
            if value.get("kind") == merged["payload"].get("kind"):
                combined = dict(merged["payload"])
                for p_key, p_val in value.items():
                    if p_val is None:
                        combined.pop(p_key, None)
                    else:
                        combined[p_key] = p_val
                merged["payload"] = combined
            else:
                merged["payload"] = deepcopy(value)
        elif key == "delivery" and isinstance(value, dict):
            if value.get("mode") == "none":
                merged["delivery"] = {"mode": "none"}
            elif isinstance(merged.get("delivery"), dict):
                combined = dict(merged["delivery"])
                # If patch switches via logical 'target' without explicit 'to', drop old 'to' so target resolves cleanly
                if "target" in value and value["target"] is not None and "to" not in value:
                    combined.pop("to", None)
                    combined.pop("threadId", None)
                if "to" in value and value["to"] is not None and "target" not in value:
                    combined.pop("target", None)
                for d_key, d_val in value.items():
                    if d_val is None:
                        combined.pop(d_key, None)
                    else:
                        combined[d_key] = d_val
                merged["delivery"] = combined
            else:
                merged["delivery"] = deepcopy(value)
        elif key == "failureAlert" and isinstance(value, dict) and isinstance(merged.get("failureAlert"), dict):
            combined = dict(merged["failureAlert"])
            for f_key, f_val in value.items():
                if f_val is None:
                    combined.pop(f_key, None)
                else:
                    combined[f_key] = f_val
            merged["failureAlert"] = combined
        elif value is None:
            merged.pop(key, None)
        else:
            merged[key] = deepcopy(value)
    return merged


def _default_declaration_key(name: str, agent_id: str | None, schedule: dict[str, Any], payload: dict[str, Any]) -> str:
    canonical = json.dumps({"name": name, "agentId": agent_id, "schedule": schedule, "payload": payload},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "ck-mcp:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


class OpenClawClient:
    """Shared stateless HTTP client for OpenClaw admin-http-rpc."""

    def __init__(self, config: OpenClawConfig, *, transport: httpx.AsyncBaseTransport | None = None):
        self.config = config
        self._transport = transport

    def _require_write_enabled(self) -> None:
        if not self.config.allow_write:
            raise OpenClawError(
                "OPENCLAW_WRITE_DISABLED",
                "Write operations are disabled (set OPENCLAW_ALLOW_WRITE=true to enable).",
            )

    async def rpc(self, method: str, params: dict[str, Any] | None = None, *, timeout: float | None = None) -> Any:
        if method not in ALLOWED_METHODS:
            raise OpenClawError("OPENCLAW_METHOD_DENIED", f"RPC method '{method}' is not allowlisted.")
        if method in WRITE_METHODS:
            self._require_write_enabled()
        return await self._send_rpc(method, params, timeout)

    async def _model_rpc(self, method, params=None):
        if method not in {"models.list", "models.authStatus", "usage.status", "usage.cost",
                          "config.get", "config.schema.lookup", "config.patch"}:
            return await self.rpc(method, params)
        if method == "config.patch":
            self._require_write_enabled()
        try:
            return await self._send_rpc(method, params, None)
        except OpenClawError as exc:
            raise OpenClawError(exc.code, "Gateway model request failed; check current revision.") from None

    async def _send_rpc(self, method, params, timeout):
        request_id = str(uuid.uuid4())
        body_payload: dict[str, Any] = {"id": request_id, "method": method, "params": params or {}}
        effective_timeout = timeout if timeout is not None else self.config.timeout_seconds

        async def _send(client: httpx.AsyncClient) -> Any:
            async with client.stream(
                "POST",
                self.config.rpc_url,
                headers={
                    "Authorization": f"Bearer {self.config.token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                json=body_payload,
                timeout=effective_timeout,
            ) as response:
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw.extend(chunk)
                    if len(raw) > MAX_RESPONSE_BYTES:
                        raise OpenClawError("OPENCLAW_RESPONSE_TOO_LARGE", "Gateway response exceeded 2 MiB limit.")
                try:
                    data = json.loads(raw) if raw else None
                except (ValueError, UnicodeError):
                    data = None
                if response.status_code in (401, 403):
                    raise OpenClawError("OPENCLAW_AUTH_ERROR", "OpenClaw Gateway authentication failed.", status=response.status_code)
                if response.status_code == 404:
                    raise OpenClawError("OPENCLAW_PLUGIN_DISABLED", "OpenClaw admin-http-rpc endpoint not found (plugin disabled?).", status=404)
                if response.status_code == 413:
                    raise OpenClawError("OPENCLAW_PAYLOAD_TOO_LARGE", "OpenClaw rejected oversized request payload.", status=413)
                if response.status_code == 429:
                    raise OpenClawError("OPENCLAW_RATE_LIMITED", "OpenClaw Gateway rate limited the request.", status=429)
                if not isinstance(data, dict):
                    raise OpenClawError(
                        "OPENCLAW_MALFORMED_RESPONSE",
                        "OpenClaw Gateway returned a non-JSON or incomplete response.",
                        status=response.status_code,
                    )
                if data.get("id") is not None and data.get("id") != request_id:
                    raise OpenClawError("OPENCLAW_CORRELATION_ERROR", "OpenClaw response ID did not match request ID.")
                if data.get("ok") is True and "payload" in data:
                    return redact(data["payload"], self.config.token)
                err = data.get("error") if isinstance(data.get("error"), dict) else {}
                err_code = err.get("code") or err.get("type") or "OPENCLAW_RPC_ERROR"
                err_msg = redact(str(err.get("message") or "OpenClaw RPC request failed."), self.config.token)[:500]
                retry_ms = err.get("retryAfterMs") if isinstance(err.get("retryAfterMs"), int) else None
                mapped = {
                    "INVALID_REQUEST": "OPENCLAW_INVALID_REQUEST",
                    "UNAVAILABLE": "OPENCLAW_UNAVAILABLE",
                    "AGENT_TIMEOUT": "OPENCLAW_TIMEOUT",
                    "NOT_LINKED": "OPENCLAW_CONFLICT",
                    "NOT_PAIRED": "OPENCLAW_CONFLICT",
                }.get(str(err_code), "OPENCLAW_RPC_ERROR")
                raise OpenClawError(mapped, err_msg, status=response.status_code, retry_after_ms=retry_ms)

        try:
            if self._transport is not None:
                async with httpx.AsyncClient(transport=self._transport, trust_env=False,
                                             follow_redirects=False, timeout=effective_timeout) as client:
                    return await _send(client)
            return await _send(_shared_http_client())
        except OpenClawError:
            raise
        except (TimeoutError, httpx.TimeoutException):
            raise OpenClawError("OPENCLAW_TIMEOUT", "OpenClaw Gateway request timed out.") from None
        except (httpx.NetworkError, httpx.RemoteProtocolError, OSError):
            raise OpenClawError("OPENCLAW_UNAVAILABLE", "OpenClaw Gateway is unreachable.") from None
        except Exception:
            raise OpenClawError("OPENCLAW_UNAVAILABLE", "OpenClaw Gateway request failed unexpectedly.") from None

    async def status(self) -> dict[str, Any]:
        health, gw_status, cron_status = await asyncio.gather(
            self.rpc("health", {}),
            self.rpc("status", {}),
            self.rpc("cron.status", {}),
        )
        return {
            "ok": True,
            "health": health,
            "status": gw_status,
            "cron": cron_status,
            "write_enabled": self.config.allow_write,
            "allowed_agents": sorted(self.config.allowed_agents),
            "telegram_delivery_configured": bool(self.config.allowed_telegram_chat_ids),
            "telegram_topics_configured": self.config.telegram_topics.configured,
            "telegram_topics_count": len(self.config.telegram_topics.by_id),
        }

    async def agents_list(self) -> dict[str, Any]:
        payload = await self.rpc("agents.list", {})
        return {
            "ok": True,
            "result": payload,
            "allowed_agents": sorted(self.config.allowed_agents),
        }

    async def cron_list(
        self,
        *,
        include_disabled: bool = True,
        agent_id: str | None = None,
        query: str | None = None,
        enabled: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        if type(include_disabled) is not bool:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "include_disabled must be a boolean.")
        if type(limit) is not int or not 1 <= limit <= 200:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "limit must be between 1 and 200.")
        if type(offset) is not int or offset < 0:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "offset must be >= 0.")
        params: dict[str, Any] = {"includeDisabled": include_disabled, "limit": limit, "offset": offset}
        if agent_id is not None:
            params["agentId"] = _check_non_empty_str(agent_id, "agent_id", 128)
        if query is not None:
            params["query"] = str(query)[:200]
        if enabled is not None:
            if enabled not in ALLOWED_ENABLED_FILTERS:
                raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "enabled must be 'all', 'enabled', or 'disabled'.")
            params["enabled"] = enabled
        res = await self.rpc("cron.list", params)
        if isinstance(res, dict) and isinstance(res.get("jobs"), list):
            res = dict(res)
            res["jobs"] = [_enrich_job(j, self.config) for j in res["jobs"]]
        return {"ok": True, "result": res}

    async def cron_get(self, job_id: str) -> dict[str, Any]:
        job = await self.rpc("cron.get", {"id": _check_job_id(job_id)})
        return {"ok": True, "job": _enrich_job(job, self.config)}

    async def cron_runs(
        self,
        *,
        job_id: str | None = None,
        limit: int = 20,
        offset: int = 0,
        status: str | None = None,
    ) -> dict[str, Any]:
        if type(limit) is not int or not 1 <= limit <= 200:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "limit must be between 1 and 200.")
        if type(offset) is not int or offset < 0:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "offset must be >= 0.")
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if job_id is not None:
            params["id"] = _check_job_id(job_id)
            params["scope"] = "job"
        else:
            params["scope"] = "all"
        if status is not None:
            if status not in ALLOWED_RUN_STATUS_FILTERS:
                raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "status must be 'all', 'ok', 'error', or 'skipped'.")
            params["status"] = status
        return {"ok": True, "result": await self.rpc("cron.runs", params)}

    async def cron_add(self, **kwargs):
        params = await self.prepare_cron_add(**kwargs)
        return {"ok": True, "result": await self.rpc("cron.add", params)}

    async def prepare_cron_add(
        self,
        *,
        name: str,
        schedule: dict[str, Any],
        payload: dict[str, Any],
        enabled: bool = True,
        session_target: str = "isolated",
        wake_mode: str = "now",
        agent_id: str | None = None,
        delivery: dict[str, Any] | None = None,
        description: str | None = None,
        delete_after_run: bool | None = None,
        declaration_key: str | None = None,
        failure_alert: dict[str, Any] | bool | None = None,
    ) -> dict[str, Any]:
        self._require_write_enabled()
        clean_name = _check_non_empty_str(name, "name", 200)
        if type(enabled) is not bool:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "enabled must be a boolean.")
        clean_schedule = _validate_schedule(schedule)
        clean_payload = _validate_payload(payload)
        if "toolsAllow" in clean_payload:
            requested = set(clean_payload["toolsAllow"])
            if not requested or "*" in requested or not requested <= self.config.cron_tools:
                raise OpenClawError("OPENCLAW_POLICY_DENIED", "Explicit cron tools must be allowed by the operator.")
        from openclaw_models import cron_guard
        await cron_guard(self, clean_payload, agent_id)
        clean_session_target = _validate_session_target(session_target)
        clean_wake_mode = _validate_wake_mode(wake_mode)
        clean_agent_id = _check_agent_id(agent_id, self.config)
        clean_delivery = _validate_delivery(delivery, self.config)
        clean_failure_alert = _validate_failure_alert(failure_alert, self.config)
        if declaration_key is not None:
            clean_key = _check_non_empty_str(declaration_key, "declaration_key", 200)
            if not DECLARATION_KEY_RE.fullmatch(clean_key):
                raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "declaration_key must not start with whitespace.")
        else:
            clean_key = _default_declaration_key(clean_name, clean_agent_id, clean_schedule, clean_payload)
        # Preserve existing declaration keys while preventing implicit wildcard grants.
        if "toolsAllow" not in clean_payload:
            clean_payload["toolsAllow"] = ["session_status"]
        params: dict[str, Any] = {
            "name": clean_name,
            "declarationKey": clean_key,
            "enabled": enabled,
            "schedule": clean_schedule,
            "sessionTarget": clean_session_target,
            "wakeMode": clean_wake_mode,
            "payload": clean_payload,
            "delivery": clean_delivery,
        }
        if clean_agent_id is not None:
            params["agentId"] = clean_agent_id
        if description is not None:
            params["description"] = str(description)[:1000]
        if delete_after_run is not None:
            if type(delete_after_run) is not bool:
                raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "delete_after_run must be a boolean.")
            params["deleteAfterRun"] = delete_after_run
        if clean_failure_alert is not None:
            params["failureAlert"] = clean_failure_alert
        return params

    async def _resolved_job(self, job):
        view = deepcopy(job)
        if not view.get("agentId") and self.config.allowed_agents:
            agent = view.get("effectiveAgentId")
            if not agent:
                agent = (await self.rpc("agents.list")).get("defaultId")
            view["agentId"] = _check_agent_id(agent,self.config)
        return view

    async def cron_update(
        self,
        *,
        job_id: str,
        patch: dict[str, Any],
        expected_config_revision: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        self._require_write_enabled()
        clean_id = _check_job_id(job_id)
        if not isinstance(patch, dict) or not patch:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "patch must be a non-empty object.")
        allowed_patch_keys = {
            "name", "displayName", "description", "enabled", "deleteAfterRun",
            "agentId", "schedule", "sessionTarget", "wakeMode", "payload",
            "delivery", "failureAlert",
        }
        extra = set(patch) - allowed_patch_keys
        if extra:
            raise OpenClawError("OPENCLAW_POLICY_DENIED", f"Disallowed or unsupported patch fields: {sorted(extra)}")
        existing = await self.rpc("cron.get", {"id": clean_id})
        if not isinstance(existing, dict):
            raise OpenClawError("OPENCLAW_MALFORMED_RESPONSE", "Existing job could not be loaded for validation.")
        if (existing.get("declarationKey") or "").startswith("heartbeat:"):
            raise OpenClawError("OPENCLAW_SYSTEM_OWNED","Gateway-owned monitor. Manage via heartbeat configuration.")
        revision = expected_config_revision
        if revision is not None:
            revision = _check_non_empty_str(revision, "expected_config_revision", 128)
        elif isinstance(existing.get("configRevision"), str) and existing["configRevision"]:
            revision = existing["configRevision"]
        from openclaw_models import cron_guard
        if not revision or revision != existing.get("configRevision"):
            raise OpenClawError("OPENCLAW_CONFLICT","Read the current job revision before updating.")
        patch = deepcopy(patch)
        for flag in ("enabled","deleteAfterRun"):
            if flag in patch and type(patch[flag]) is not bool:
                raise OpenClawError("OPENCLAW_INVALID_ARGUMENT","Expected a boolean.")
        for label in ("name","description","displayName"):
            if label in patch and not (label=="displayName" and patch[label] is None):
                _check_non_empty_str(patch[label],label,1000 if label=="description" else 200)
        prior = existing.get("payload") or {}
        if "agentId" in patch and (not isinstance(patch["agentId"],str) or not patch["agentId"].strip()):
            raise OpenClawError("OPENCLAW_AGENT_DENIED","An explicit agent must be authorized.")
        if "payload" in patch:
            delta=patch["payload"]
            if not isinstance(delta,dict) or not delta or prior.get("kind") not in ALLOWED_PAYLOAD_KINDS:
                raise OpenClawError("OPENCLAW_POLICY_DENIED","Unsupported payload change.")
            delta.setdefault("kind",prior["kind"])
            if delta["kind"] != prior["kind"] or set(delta) - {
                "kind","message","text","model","thinking","fallbacks","timeoutSeconds","lightContext","toolsAllow"
            }:
                raise OpenClawError("OPENCLAW_POLICY_DENIED","Unsupported payload change.")
            if any(v is None and k not in {"model","thinking","fallbacks","timeoutSeconds"} for k,v in delta.items()):
                raise OpenClawError("OPENCLAW_INVALID_ARGUMENT","Invalid null payload field.")
            if "message" in delta or "text" in delta:
                _check_non_empty_str(delta.get("message",delta.get("text")),"prompt",MAX_MESSAGE_CHARS)
            if "toolsAllow" in delta:
                requested=set(_validate_tools_allow(delta["toolsAllow"]))
                allowed=set(prior.get("toolsAllow") or [])
                if not requested or "*" in requested or not requested <= self.config.cron_tools or (
                    "*" not in allowed and not requested <= allowed
                ):
                    raise OpenClawError("OPENCLAW_POLICY_DENIED","Tool grants may only narrow.")
        if "schedule" in patch and isinstance(patch["schedule"],dict):
            old=existing["schedule"]
            if patch["schedule"].get("kind",old["kind"])==old["kind"]:
                patch["schedule"]={**old,**patch["schedule"]}
        merged = _merge_job_patch(existing, patch)
        disable_only=patch=={"enabled":False}
        if "delivery" in patch and (not isinstance(patch["delivery"],dict) or
                set(patch["delivery"])-{"mode","channel","target","to","threadId","bestEffort","accountId","failureDestination"}):
            raise OpenClawError("OPENCLAW_DELIVERY_DENIED","Use an explicit delivery mode.")
        if not disable_only:
            if "agentId" in patch:
                _check_agent_id(patch["agentId"],self.config)
            merged=await self._resolved_job(merged)
            _validate_full_job(merged, self.config)
            if {"model","thinking","fallbacks"}.intersection(patch.get("payload",{})) or (
                ("agentId" in patch or patch.get("enabled")) and "model" in merged.get("payload",{})
            ):
                await cron_guard(self, merged["payload"], merged.get("agentId"))
        clean_patch = deepcopy(patch)
        if "delivery" in clean_patch and isinstance(merged.get("delivery"), dict):
            clean_patch["delivery"] = _validate_delivery(merged["delivery"], self.config, allow_server_fields=True)
            delivery=clean_patch["delivery"]
            # The gateway merges delivery patches. 'none' alone retains the old address.
            if delivery["mode"] == "none":
                for field_name in ("channel", "to", "accountId"):
                    if (existing.get("delivery") or {}).get(field_name) is not None:
                        delivery[field_name] = None
            if (existing.get("delivery") or {}).get("threadId") is not None:
                delivery["threadId"]=None
        if "failureAlert" in clean_patch and merged.get("failureAlert") is not None:
            clean_patch["failureAlert"] = _validate_failure_alert(merged["failureAlert"], self.config)
        params: dict[str, Any] = {"id": clean_id, "patch": clean_patch}
        if revision is not None:
            params["expectedConfigRevision"] = revision
        fields = sorted(k for k in clean_patch if existing.get(k)!=merged.get(k))
        if dry_run:
            return dict(ok=True,dryRun=True,valid=True,revision=revision,changedFields=fields,
                        before={k:existing.get(k) for k in fields},after={k:merged.get(k) for k in fields},
                        implicitAgent=not bool(existing.get("agentId")),
                        warnings=["Existing wildcard tool policy"] if "*" in prior.get("toolsAllow",[]) else [])
        await self.rpc("cron.update", params)
        stored=await self.rpc("cron.get", {"id":clean_id})
        def matches(value, expected):
            if isinstance(expected,dict):
                return isinstance(value,dict) and all(matches(value.get(k),v) for k,v in expected.items())
            return value==expected
        if not matches(stored,clean_patch) or stored.get("id") != clean_id or not stored.get("configRevision") or (
                fields and stored["configRevision"]==revision):
            raise OpenClawError("OPENCLAW_VERIFY_REQUIRED","Check saved job before retrying.")
        return {"ok": True,"changedFields":fields,"result":_enrich_job(stored,self.config)}

    async def cron_remove(self, job_id: str) -> dict[str, Any]:
        self._require_write_enabled()
        clean_id = _check_job_id(job_id)
        job=await self._resolved_job(await self.rpc("cron.get",{"id":clean_id}))
        _check_agent_id(job.get("agentId"),self.config)
        if (job.get("declarationKey") or "").startswith("heartbeat:"):
            raise OpenClawError("OPENCLAW_SYSTEM_OWNED","Gateway-owned monitor.")
        return {"ok": True, "result": await self.rpc("cron.remove", {"id": clean_id})}

    async def cron_run(
        self,
        *,
        job_id: str,
        mode: str = "force",
        wait_timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        self._require_write_enabled()
        clean_id = _check_job_id(job_id)
        if mode not in ALLOWED_RUN_MODES:
            raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", "mode must be 'due', 'force', or 'if-enabled'.")
        existing = await self.rpc("cron.get", {"id": clean_id})
        if not isinstance(existing, dict):
            raise OpenClawError("OPENCLAW_MALFORMED_RESPONSE", "Existing job could not be loaded for validation.")
        existing=await self._resolved_job(existing)
        _validate_full_job(existing, self.config)
        if "model" in existing["payload"]:
            from openclaw_models import cron_guard
            await cron_guard(self,existing["payload"],existing.get("agentId"))
        params: dict[str, Any] = {"id": clean_id, "mode": mode}
        timeout = self.config.timeout_seconds
        if wait_timeout_ms is not None:
            if type(wait_timeout_ms) is not int or not 0 <= wait_timeout_ms <= MAX_WAIT_TIMEOUT_MS:
                raise OpenClawError("OPENCLAW_INVALID_ARGUMENT", f"wait_timeout_ms must be between 0 and {MAX_WAIT_TIMEOUT_MS}.")
            params["waitTimeoutMs"] = wait_timeout_ms
            timeout = max(timeout, (wait_timeout_ms / 1000.0) + 10.0)
        return {"ok": True, "result": await self.rpc("cron.run", params, timeout=timeout)}


async def call_openclaw(method: str, **kwargs: Any) -> dict[str, Any]:
    try:
        from openclaw_resources import TOPIC_LOCK
        if method in {"cron_update", "cron_add", "cron_remove", "cron_run"}:
            if not TOPIC_LOCK.acquire(blocking=False):
                raise OpenClawError("TOPIC_BUSY", "A scheduling operation is in progress.")
            try:
                return await getattr(OpenClawClient(OpenClawConfig.from_env()), method)(**kwargs)
            finally:
                TOPIC_LOCK.release()
        return await getattr(OpenClawClient(OpenClawConfig.from_env()), method)(**kwargs)
    except OpenClawError as exc:
        return exc.as_dict()
    except Exception:
        return OpenClawError("OPENCLAW_UNAVAILABLE", "OpenClaw request could not be completed.").as_dict()


# Forum administration. Keep the token out of HTTP client request logs, redirects,
# proxies, trace hooks, exception strings and MCP results.
class TelegramForum:
    METHODS = frozenset({
        "getMe", "getChat", "getChatMember", "getForumTopicIconStickers",
        "createForumTopic", "editForumTopic", "closeForumTopic", "reopenForumTopic",
    })

    def __init__(self, chat):
        self.chat = chat
        path = Path(os.getenv("OPENCLAW_TELEGRAM_BOT_TOKEN_FILE", "/data/telegram-bot-token"))
        try:
            if (path.is_symlink() or not path.is_file() or path.stat().st_size > 256
                    or (os.name == "posix" and path.stat().st_mode & 0o077)):
                raise ValueError()
            token = path.read_text(encoding="ascii").strip()
            if not re.fullmatch(r"[0-9]{5,16}:[a-zA-Z0-9_-]{30,100}", token):
                raise ValueError()
        except (OSError, ValueError):
            raise OpenClawError("BOT_SECRET_UNAVAILABLE", "Provision the existing bot secret file.") from None
        self._token = token

    def _post(self, method, params):
        from http.client import HTTPSConnection
        conn = HTTPSConnection("api.telegram.org", timeout=10)
        conn.set_debuglevel(0)
        try:
            conn.request("POST", "/bot" + self._token + "/" + method, json.dumps(params),
                         {"Content-Type": "application/json"})
            response = conn.getresponse()
            body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise ValueError()
            data = json.loads(body)
            if response.status == 200 and data.get("ok") is True:
                return redact(data["result"], self._token)
            if response.status in {400, 401, 403, 404, 429} and data.get("ok") is False:
                raise OpenClawError("TELEGRAM_REJECTED", "Telegram rejected the request.")
            raise ValueError()
        except OpenClawError:
            raise
        except Exception:
            raise OpenClawError("TELEGRAM_UNKNOWN", "Telegram outcome unknown. Reconcile before retry.") from None
        finally:
            conn.close()

    async def call(self, method, **params):
        if method not in self.METHODS or "chat_id" in params:
            raise OpenClawError("TELEGRAM_DENIED", "Forbidden Telegram request.")
        if method not in {"getMe", "getForumTopicIconStickers"}:
            params["chat_id"] = self.chat
        try:
            async with asyncio.timeout(15):
                return await asyncio.to_thread(self._post, method, params)
        except TimeoutError:
            raise OpenClawError("TELEGRAM_UNKNOWN", "Telegram outcome unknown.") from None

    async def permissions(self, client):
        me = await self.call("getMe")
        # Narrow private call, never expose arbitrary methods, probes or config.
        channels = await client._send_rpc("channels.status", {"probe": True}, None)
        accounts = channels["channelAccounts"]["telegram"]
        active = [a for a in accounts if a.get("enabled", True) and a.get("configured", True)]
        if (len(active) != 1 or me.get("is_bot") is not True or type(me.get("id")) is not int
                or (active[0].get("probe") or {}).get("bot", {}).get("id") != me["id"]):
            raise OpenClawError("BOT_MISMATCH", "Cannot verify the OpenClaw Telegram identity.")
        group = await self.call("getChat")
        if (str(group.get("id")) != self.chat or group.get("type") != "supergroup"
                or group.get("is_forum") is not True):
            raise OpenClawError("FORUM_MISMATCH", "Cannot verify the authorized forum.")
        member = await self.call("getChatMember", user_id=me["id"])
        if member.get("user", {}).get("id") != me["id"]:
            raise OpenClawError("BOT_MISMATCH", "Unexpected member identity.")
        allowed = member.get("status") == "administrator" and member.get("can_manage_topics") is True
        return {"source": "telegram", "forum": True, "openClawBot": True,
                "can_manage_topics": allowed, "botId": me["id"]}

    async def icons(self):
        rows = await self.call("getForumTopicIconStickers")
        return [{"id": row["custom_emoji_id"], "emoji": str(row.get("emoji", ""))[:24]}
                for row in rows if re.fullmatch(r"[0-9]{1,24}", row.get("custom_emoji_id", ""))]
