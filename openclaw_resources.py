"""Generic, server-side registered OpenClaw job resource management.

Exposes only explicitly registered resource IDs from a read-only registry JSON.
Enforces:
- No arbitrary caller-supplied file paths.
- Symlink-, path-traversal-, and TOCTOU-resistant file access (O_NOFOLLOW + lstat walk).
- Strict Draft 2020-12 JSON Schema validation (via jsonschema, already shipped with mcp)
  with closed keyword allowlist, NaN/Infinity rejection, nesting-depth & size limits,
  custom x-uniqueBy / x-allowedUrlHosts checks, and optional semantic validators.
- Cross-process + in-process exclusive per-resource locking around revision verification,
  validation, pre-write backup, and atomic write (tempfile + fsync + chmod 0644 + os.replace).
- Mandatory optimistic concurrency (expected_revision), dry_run, no-op detection, and
  separate write kill-switch (OPENCLAW_ALLOW_RESOURCE_WRITE=true, default false).
"""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import stat
import threading
import time
import unicodedata
from typing import Any
from urllib.parse import urlsplit

import jsonschema

from openclaw_client import (OpenClawClient, OpenClawConfig, OpenClawError, TelegramForum,
                             TELEGRAM_TOPIC_ADDRESS_RE, TELEGRAM_SUPERGROUP_RE,
                             TelegramTopicEntry, _validate_full_job)
from openclaw_models import actor, digest, ticket

try:
    import fcntl  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Windows
    fcntl = None

try:
    import msvcrt  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None


VALID_KINDS = frozenset({"config", "source", "status"})
RESOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
REVISION_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ISIN_RE = re.compile(r"^[A-Z]{2}[A-Z0-9]{9}[0-9]$")
TICKER_RE = re.compile(r"^[A-Za-z0-9._^=%-]{1,24}$")
COINGECKO_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
TELEGRAM_SUPERGROUP_ID_RE = re.compile(r"^-100\d{5,20}$")
TELEGRAM_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
DEFAULT_MAX_BYTES = 131_072  # 128 KiB
MAX_ALLOWED_BYTES = 524_288  # 512 KiB hard ceiling
DEFAULT_MAX_DEPTH = 12
MAX_BACKUPS_PER_RESOURCE = 5

# Closed set of supported Draft 2020-12 JSON Schema keywords + explicit extensions.
# Any unknown keyword in a registry schema is rejected fail-closed.
SUPPORTED_SCHEMA_KEYWORDS = frozenset({
    "$schema",
    "title",
    "description",
    "type",
    "enum",
    "const",
    "default",
    "required",
    "properties",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minLength",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "minProperties",
    "maxProperties",
    "anyOf",
    "oneOf",
    "allOf",
    "if",
    "then",
    "else",
    "not",
    "x-uniqueBy",
    "x-allowedUrlHosts",
})

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.RLock] = {}


def _get_thread_lock(resource_id: str) -> threading.RLock:
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(resource_id)
        if lock is None:
            lock = threading.RLock()
            _THREAD_LOCKS[resource_id] = lock
        return lock


def _parse_bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(val, maximum))


class ResourceError(Exception):
    """Structured, safe-to-return error (never leaks secrets or raw host internals)."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}

    def as_dict(self) -> dict[str, Any]:
        err: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            err["details"] = self.details
        return {"ok": False, "error": err}


@dataclass(frozen=True)
class ResourceSpec:
    id: str
    name: str
    description: str
    kind: str
    jobs: tuple[str, ...]
    path: Path
    readable: bool
    writable: bool
    max_bytes: int
    schema: dict[str, Any] | None
    semantic_validator: str | None


@dataclass(frozen=True)
class ResourceRegistry:
    registry_path: Path
    allowed_read_roots: tuple[Path, ...]
    allowed_write_roots: tuple[Path, ...]
    backup_dir: Path | None
    lock_dir: Path | None
    resources: dict[str, ResourceSpec]
    write_enabled: bool
    default_max_bytes: int


def _assert_no_symlinks_in_relative_path(root: Path, target: Path) -> None:
    """Walk every path component from root to target and reject any symlink."""
    try:
        root_real = Path(os.path.realpath(root))
    except OSError as exc:
        raise ResourceError("path_error", "Allowed root directory is inaccessible.") from exc

    # Ensure root itself is not a symlink if it exists
    try:
        st_root = os.lstat(root)
        if stat.S_ISLNK(st_root.st_mode):
            raise ResourceError("symlink_rejected", "Allowed root path must not be a symlink.")
    except FileNotFoundError as exc:
        raise ResourceError("path_error", "Allowed root directory does not exist.") from exc

    # Normalize lexical path without resolving symlinks first
    abs_root = Path(os.path.abspath(root))
    abs_target = Path(os.path.abspath(target))
    try:
        rel = abs_target.relative_to(abs_root)
    except ValueError as exc:
        raise ResourceError("path_outside_root", "Resource path escapes allowed root directory.") from exc

    current = abs_root
    for part in rel.parts:
        if part in ("", ".", ".."):
            raise ResourceError("path_outside_root", "Invalid path traversal component.")
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            # Missing target is allowed for non-existent files; remaining parts cannot exist either.
            break
        if stat.S_ISLNK(st.st_mode):
            raise ResourceError("symlink_rejected", "Symlinks are forbidden for managed resources.")

    # Double-check resolved realpath stays strictly inside root_real
    target_real = Path(os.path.realpath(abs_target))
    try:
        target_real.relative_to(root_real)
    except ValueError as exc:
        raise ResourceError("path_outside_root", "Resolved resource path escapes allowed root.") from exc


def _find_containing_root(target: Path, roots: tuple[Path, ...]) -> Path | None:
    abs_target = Path(os.path.abspath(target))
    for root in roots:
        abs_root = Path(os.path.abspath(root))
        try:
            abs_target.relative_to(abs_root)
            return root
        except ValueError:
            continue
    return None


def _open_nofollow_read(path: Path) -> int:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    return os.open(str(path), flags)


def _read_file_safe(root: Path, path: Path, max_bytes: int) -> tuple[bytes, float] | None:
    """Safely read a regular file without following symlinks. Returns None if missing."""
    _assert_no_symlinks_in_relative_path(root, path)
    try:
        fd = _open_nofollow_read(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if getattr(exc, "errno", None) in (40, 62):  # ELOOP on Linux/BSD
            raise ResourceError("symlink_rejected", "Symlinks are forbidden for managed resources.") from exc
        raise ResourceError("io_error", f"Unable to open resource file: {exc.strerror or type(exc).__name__}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ResourceError("invalid_file_type", "Managed resource must be a regular file.")
        if st.st_size > max_bytes:
            raise ResourceError(
                "size_limit_exceeded",
                f"Resource exceeds maximum allowed size ({max_bytes} bytes).",
                {"sizeBytes": st.st_size, "maxBytes": max_bytes},
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ResourceError(
                    "size_limit_exceeded",
                    f"Resource exceeds maximum allowed size ({max_bytes} bytes).",
                    {"maxBytes": max_bytes},
                )
            chunks.append(chunk)
        return b"".join(chunks), float(st.st_mtime)
    finally:
        os.close(fd)


def _compute_revision(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _format_mtime(mtime: float | None) -> str | None:
    if mtime is None:
        return None
    return datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _validate_schema_definition(schema: Any, path: str = "$") -> None:
    """Fail-closed validation of the schema definition itself: reject unknown keywords."""
    if not isinstance(schema, dict):
        raise ResourceError("invalid_registry", f"Schema at {path} must be a JSON object.")
    unknown = set(schema.keys()) - SUPPORTED_SCHEMA_KEYWORDS
    if unknown:
        raise ResourceError(
            "invalid_registry",
            f"Unsupported JSON Schema keyword(s) at {path}: {', '.join(sorted(unknown))}",
        )
    if "properties" in schema:
        if not isinstance(schema["properties"], dict):
            raise ResourceError("invalid_registry", f"Schema properties at {path} must be an object.")
        for prop_name, prop_schema in schema["properties"].items():
            _validate_schema_definition(prop_schema, f"{path}.properties.{prop_name}")
    if "items" in schema:
        _validate_schema_definition(schema["items"], f"{path}.items")
    for branch_kw in ("anyOf", "oneOf", "allOf"):
        if branch_kw in schema:
            if not isinstance(schema[branch_kw], list):
                raise ResourceError("invalid_registry", f"Schema {branch_kw} at {path} must be an array.")
            for idx, sub in enumerate(schema[branch_kw]):
                _validate_schema_definition(sub, f"{path}.{branch_kw}[{idx}]")
    for sub_kw in ("if", "then", "else", "not"):
        if sub_kw in schema:
            _validate_schema_definition(schema[sub_kw], f"{path}.{sub_kw}")
    if "additionalProperties" in schema and isinstance(schema["additionalProperties"], dict):
        _validate_schema_definition(schema["additionalProperties"], f"{path}.additionalProperties")
    if "x-uniqueBy" in schema:
        ub = schema["x-uniqueBy"]
        if not isinstance(ub, list) or not all(isinstance(k, str) and k for k in ub):
            raise ResourceError("invalid_registry", f"x-uniqueBy at {path} must be a list of non-empty strings.")
    if "x-allowedUrlHosts" in schema:
        hosts = schema["x-allowedUrlHosts"]
        if not isinstance(hosts, list) or not all(isinstance(h, str) and h for h in hosts):
            raise ResourceError("invalid_registry", f"x-allowedUrlHosts at {path} must be a list of hostnames.")

    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError as exc:
        raise ResourceError("invalid_registry", f"Invalid Draft 2020-12 schema at {path}: {exc.message}") from exc


def _check_json_safety(value: Any, max_depth: int = DEFAULT_MAX_DEPTH, depth: int = 0, path: str = "$") -> None:
    """Reject excessive nesting, NaN/Infinity floats, and control characters."""
    if depth > max_depth:
        raise ResourceError("validation_error", f"Maximum JSON nesting depth ({max_depth}) exceeded at {path}.")
    if isinstance(value, bool) or value is None:
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ResourceError("validation_error", f"Non-finite number (NaN/Infinity) is not allowed at {path}.")
        return
    if isinstance(value, int):
        return
    if isinstance(value, str):
        if any(ord(ch) < 32 and ch not in ("\n", "\t") for ch in value):
            raise ResourceError("validation_error", f"Control characters are not allowed in string at {path}.")
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _check_json_safety(item, max_depth, depth + 1, f"{path}[{idx}]")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ResourceError("validation_error", f"Object keys must be strings at {path}.")
            _check_json_safety(v, max_depth, depth + 1, f"{path}.{k}")
        return
    raise ResourceError("validation_error", f"Unsupported value type {type(value).__name__} at {path}.")


def _validate_custom_extensions(schema: dict[str, Any], value: Any, path: str = "$") -> None:
    """Enforce x-uniqueBy and x-allowedUrlHosts recursively alongside Draft 2020-12."""
    if isinstance(value, list):
        if "x-uniqueBy" in schema:
            for field in schema["x-uniqueBy"]:
                seen: set[Any] = set()
                for idx, item in enumerate(value):
                    if isinstance(item, dict) and field in item and item[field] is not None:
                        val = item[field]
                        if val in seen:
                            raise ResourceError(
                                "validation_error",
                                f"Duplicate value for '{field}' at {path}[{idx}]: {val!r}",
                            )
                        seen.add(val)
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                _validate_custom_extensions(item_schema, item, f"{path}[{idx}]")
    elif isinstance(value, dict):
        props = schema.get("properties")
        if isinstance(props, dict):
            for k, sub_schema in props.items():
                if k in value and isinstance(sub_schema, dict):
                    _validate_custom_extensions(sub_schema, value[k], f"{path}.{k}")
        add_props = schema.get("additionalProperties")
        if isinstance(add_props, dict):
            defined = set(props.keys()) if isinstance(props, dict) else set()
            for k, v in value.items():
                if k not in defined:
                    _validate_custom_extensions(add_props, v, f"{path}.{k}")
    elif isinstance(value, str) and "x-allowedUrlHosts" in schema:
        parsed = urlsplit(value)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ResourceError("validation_error", f"URL at {path} must use https with a valid hostname.")
        if parsed.username or parsed.password:
            raise ResourceError("validation_error", f"URL credentials are forbidden at {path}.")
        host = parsed.hostname.lower()
        try:
            ipaddress.ip_address(host)
            raise ResourceError("validation_error", f"Raw IP addresses are forbidden in URL at {path}.")
        except ValueError:
            pass
        allowed = {h.lower() for h in schema["x-allowedUrlHosts"]}
        if host not in allowed:
            raise ResourceError("validation_error", f"URL host '{host}' at {path} is not in the allowed host list.")


def _validate_isin_check_digit(isin: str) -> bool:
    if not ISIN_RE.fullmatch(isin):
        return False
    digits = ""
    for ch in isin[:-1]:
        if ch.isdigit():
            digits += ch
        else:
            digits += str(ord(ch) - 55)
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 0:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    check = (10 - (total % 10)) % 10
    return check == int(isin[-1])


def _semantic_validate_market_monitor_v1(content: Any) -> None:
    """Resource-specific semantic invariants for market-monitor.config."""
    if not isinstance(content, dict):
        raise ResourceError("validation_error", "Market monitor configuration must be a JSON object.")
    assets = content.get("assets")
    if not isinstance(assets, list):
        raise ResourceError("validation_error", "Configuration must contain an 'assets' list.")

    seen_ids: set[str] = set()
    seen_keys: set[str] = set()
    seen_isins: set[str] = set()
    for idx, asset in enumerate(assets):
        if not isinstance(asset, dict):
            raise ResourceError("validation_error", f"assets[{idx}] must be an object.")
        aid = asset.get("id")
        key = asset.get("key")
        if aid in seen_ids:
            raise ResourceError("validation_error", f"Duplicate asset id '{aid}' at assets[{idx}].")
        seen_ids.add(aid)
        if key in seen_keys:
            raise ResourceError("validation_error", f"Duplicate asset key '{key}' at assets[{idx}].")
        seen_keys.add(key)

        group = asset.get("group")
        cat = asset.get("category")
        provider = asset.get("provider")
        symbol = asset.get("symbol")
        fallback_symbol = asset.get("fallbackSymbol")
        cg_id = asset.get("coingeckoId")
        cb_product = asset.get("coinbaseProduct")
        isin = asset.get("isin")

        if group == "crypto" and cat != "crypto":
            raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): group='crypto' requires category='crypto'.")
        if group == "market" and cat == "crypto":
            raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): group='market' cannot use category='crypto'.")

        if provider == "yahoo":
            if not isinstance(symbol, str) or not TICKER_RE.fullmatch(symbol):
                raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): provider='yahoo' requires a valid 'symbol'.")
            if cg_id is not None:
                raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): provider='yahoo' must not set 'coingeckoId'.")
            if fallback_symbol is not None:
                if not isinstance(fallback_symbol, str) or not TICKER_RE.fullmatch(fallback_symbol):
                    raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): invalid 'fallbackSymbol'.")
                if fallback_symbol == symbol:
                    raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): 'fallbackSymbol' must differ from 'symbol'.")
        elif provider == "coingecko":
            if not isinstance(cg_id, str) or not COINGECKO_ID_RE.fullmatch(cg_id):
                raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): provider='coingecko' requires a valid 'coingeckoId'.")
            if symbol is not None:
                raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): provider='coingecko' must not set 'symbol'.")
            if fallback_symbol is not None:
                raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): provider='coingecko' must not set 'fallbackSymbol'.")
            if cb_product is not None and (not isinstance(cb_product, str) or not re.fullmatch(r"^[A-Z0-9]{2,12}-USD$", cb_product)):
                raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): invalid coinbaseProduct format.")
        else:
            raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): unsupported provider '{provider}'.")

        if isin is not None:
            if not isinstance(isin, str) or not _validate_isin_check_digit(isin):
                raise ResourceError("validation_error", f"assets[{idx}] ('{aid}'): invalid ISIN '{isin}'.")
            if isin in seen_isins:
                raise ResourceError("validation_error", f"Duplicate ISIN '{isin}' at assets[{idx}].")
            seen_isins.add(isin)


def _semantic_validate_telegram_topics_v1(content: Any) -> None:
    """Resource-specific semantic invariants for telegram-topics.config.

    Security boundary: a resource update can NEVER authorize a new Telegram group.
    Every group.chatId must already be present in OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS.
    """
    if not isinstance(content, dict) or content.get("schemaVersion") != 1:
        raise ResourceError("validation_error", "Telegram topics config must be an object with schemaVersion=1.")
    groups = content.get("groups")
    if not isinstance(groups, list) or not groups:
        raise ResourceError("validation_error", "Telegram topics config must contain a non-empty 'groups' list.")

    raw_allowed = os.getenv("OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS", "")
    allowed_chat_ids = {item.strip().removeprefix("telegram:") for item in raw_allowed.split(",") if item.strip()}

    seen_group_ids: set[str] = set()
    seen_chat_ids: set[str] = set()
    seen_topic_ids: set[str] = set()
    for g_idx, group in enumerate(groups):
        if not isinstance(group, dict):
            raise ResourceError("validation_error", f"groups[{g_idx}] must be an object.")
        gid = group.get("id")
        chat_id = group.get("chatId")
        if not isinstance(gid, str) or not TELEGRAM_SLUG_RE.fullmatch(gid):
            raise ResourceError("validation_error", f"groups[{g_idx}] has invalid id.")
        if gid in seen_group_ids:
            raise ResourceError("validation_error", f"Duplicate group id '{gid}'.")
        seen_group_ids.add(gid)

        if not isinstance(chat_id, str) or not TELEGRAM_SUPERGROUP_ID_RE.fullmatch(chat_id):
            raise ResourceError("validation_error", f"groups[{g_idx}] ('{gid}'): chatId must be a valid negative supergroup ID (-100...).")
        if chat_id in seen_chat_ids:
            raise ResourceError("validation_error", f"Duplicate group chatId '{chat_id}'.")
        seen_chat_ids.add(chat_id)

        if not allowed_chat_ids or chat_id not in allowed_chat_ids:
            raise ResourceError(
                "group_not_authorized",
                f"Group '{gid}' chatId is not in the admin-controlled OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS allowlist.",
            )

        topics = group.get("topics")
        if not isinstance(topics, list) or not topics:
            raise ResourceError("validation_error", f"groups[{g_idx}] ('{gid}') must contain a non-empty 'topics' list.")
        seen_threads: set[int] = set()
        for t_idx, topic in enumerate(topics):
            if not isinstance(topic, dict):
                raise ResourceError("validation_error", f"groups[{g_idx}].topics[{t_idx}] must be an object.")
            tid_slug = topic.get("id")
            thread_id = topic.get("threadId")
            is_general = bool(topic.get("isGeneral", False))
            if not isinstance(tid_slug, str) or not TELEGRAM_SLUG_RE.fullmatch(tid_slug):
                raise ResourceError("validation_error", f"groups[{g_idx}].topics[{t_idx}] has invalid id.")
            if tid_slug in seen_topic_ids:
                raise ResourceError("validation_error", f"Duplicate topic id '{tid_slug}'.")
            seen_topic_ids.add(tid_slug)
            if type(thread_id) is not int or not 1 <= thread_id <= 2_147_483_647:
                raise ResourceError("validation_error", f"Topic '{tid_slug}' threadId must be a positive integer.")
            if is_general and thread_id != 1:
                raise ResourceError("validation_error", f"Topic '{tid_slug}' marked isGeneral=true must use threadId=1.")
            if thread_id in seen_threads:
                raise ResourceError("validation_error", f"Duplicate threadId {thread_id} in group '{gid}'.")
            seen_threads.add(thread_id)


SEMANTIC_VALIDATORS = {
    "market-monitor-v1": _semantic_validate_market_monitor_v1,
    "telegram-topics-v1": _semantic_validate_telegram_topics_v1,
}


def validate_resource_content(spec: ResourceSpec, content: Any) -> bytes:
    """Validate JSON content against safety limits, Draft 2020-12 schema, extensions, and semantic rules."""
    _check_json_safety(content)

    if spec.schema is not None:
        validator = jsonschema.Draft202012Validator(spec.schema)
        errors = sorted(validator.iter_errors(content), key=lambda e: list(e.path))
        if errors:
            first = errors[0]
            loc = "$" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in first.path)
            raise ResourceError(
                "validation_error",
                f"Schema validation failed at {loc}: {first.message}",
                {"path": loc, "errorCount": len(errors)},
            )
        _validate_custom_extensions(spec.schema, content)

    if spec.semantic_validator:
        fn = SEMANTIC_VALIDATORS.get(spec.semantic_validator)
        if fn is None:
            raise ResourceError("invalid_registry", f"Unknown semantic validator: {spec.semantic_validator}")
        fn(content)

    encoded = (json.dumps(content, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    if len(encoded) > spec.max_bytes:
        raise ResourceError(
            "size_limit_exceeded",
            f"Serialized configuration exceeds maximum allowed size ({spec.max_bytes} bytes).",
            {"sizeBytes": len(encoded), "maxBytes": spec.max_bytes},
        )
    return encoded


def load_registry() -> ResourceRegistry:
    """Load and validate the server-side read-only resource registry from env."""
    reg_env = (os.getenv("OPENCLAW_RESOURCES_REGISTRY") or "").strip()
    if not reg_env:
        raise ResourceError(
            "not_configured",
            "OpenClaw resource management is not configured (OPENCLAW_RESOURCES_REGISTRY is unset).",
        )

    reg_path = Path(reg_env)
    try:
        st = os.lstat(reg_path)
    except FileNotFoundError as exc:
        raise ResourceError("registry_missing", "Configured OpenClaw resource registry file does not exist.") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ResourceError("invalid_registry", "Resource registry must be a regular non-symlink file.")

    try:
        raw = reg_path.read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ResourceError("invalid_registry", f"Failed to parse resource registry JSON: {type(exc).__name__}") from exc

    if not isinstance(data, dict) or data.get("version") != 1:
        raise ResourceError("invalid_registry", "Resource registry must be a JSON object with version=1.")

    default_max = _parse_int_env("OPENCLAW_RESOURCE_MAX_BYTES", DEFAULT_MAX_BYTES, 1024, MAX_ALLOWED_BYTES)
    write_enabled = _parse_bool_env("OPENCLAW_ALLOW_RESOURCE_WRITE", default=False)

    def _parse_roots(key: str, required: bool = True) -> tuple[Path, ...]:
        val = data.get(key)
        if not isinstance(val, list) or (required and not val):
            raise ResourceError("invalid_registry", f"Registry '{key}' must be a list of directory paths.")
        roots = []
        for item in val:
            if not isinstance(item, str) or not item.strip():
                raise ResourceError("invalid_registry", f"Registry '{key}' contains an invalid path.")
            roots.append(Path(item.strip()))
        return tuple(roots)

    read_roots = _parse_roots("allowedReadRoots", required=True)
    write_roots = _parse_roots("allowedWriteRoots", required=False)

    backup_dir_raw = data.get("backupDir")
    backup_dir = Path(backup_dir_raw.strip()) if isinstance(backup_dir_raw, str) and backup_dir_raw.strip() else None
    if backup_dir is not None and write_roots:
        if _find_containing_root(backup_dir, write_roots) is None:
            raise ResourceError("invalid_registry", "Registry 'backupDir' must reside inside 'allowedWriteRoots'.")

    lock_dir_raw = data.get("lockDir")
    lock_dir = Path(lock_dir_raw.strip()) if isinstance(lock_dir_raw, str) and lock_dir_raw.strip() else None
    if lock_dir is not None and write_roots:
        if _find_containing_root(lock_dir, write_roots) is None:
            raise ResourceError("invalid_registry", "Registry 'lockDir' must reside inside 'allowedWriteRoots'.")

    raw_resources = data.get("resources")
    if not isinstance(raw_resources, list):
        raise ResourceError("invalid_registry", "Registry 'resources' must be a list.")

    resources: dict[str, ResourceSpec] = {}
    for entry in raw_resources:
        if not isinstance(entry, dict):
            raise ResourceError("invalid_registry", "Each registry resource entry must be an object.")
        rid = entry.get("id")
        if not isinstance(rid, str) or not RESOURCE_ID_RE.fullmatch(rid):
            raise ResourceError("invalid_registry", f"Invalid resource id: {rid!r}")
        if rid in resources:
            raise ResourceError("invalid_registry", f"Duplicate resource id in registry: {rid!r}")

        kind = entry.get("kind")
        if kind not in VALID_KINDS:
            raise ResourceError("invalid_registry", f"Resource '{rid}' has invalid kind: {kind!r}")

        path_str = entry.get("path")
        if not isinstance(path_str, str) or not path_str.strip():
            raise ResourceError("invalid_registry", f"Resource '{rid}' requires a non-empty path.")
        res_path = Path(path_str.strip())

        readable = bool(entry.get("readable", True))
        writable = bool(entry.get("writable", False))
        if writable and kind != "config":
            raise ResourceError("invalid_registry", f"Resource '{rid}': only kind='config' resources may be writable.")

        if readable and _find_containing_root(res_path, read_roots) is None:
            raise ResourceError("invalid_registry", f"Resource '{rid}' path is outside allowedReadRoots.")
        if writable and _find_containing_root(res_path, write_roots) is None:
            raise ResourceError("invalid_registry", f"Resource '{rid}' path is outside allowedWriteRoots.")

        max_bytes = entry.get("maxBytes", default_max)
        if not isinstance(max_bytes, int) or max_bytes < 256 or max_bytes > MAX_ALLOWED_BYTES:
            raise ResourceError("invalid_registry", f"Resource '{rid}' has invalid maxBytes.")

        schema = entry.get("schema")
        if writable and schema is None:
            raise ResourceError("invalid_registry", f"Writable resource '{rid}' must declare a JSON Schema.")
        if schema is not None:
            _validate_schema_definition(schema, f"resources[{rid}].schema")

        sem_val = entry.get("semanticValidator")
        if sem_val is not None:
            if not isinstance(sem_val, str) or sem_val not in SEMANTIC_VALIDATORS:
                raise ResourceError("invalid_registry", f"Resource '{rid}' references unknown semanticValidator '{sem_val}'.")

        jobs_raw = entry.get("jobs", [])
        if not isinstance(jobs_raw, list) or not all(isinstance(j, str) and j.strip() for j in jobs_raw):
            raise ResourceError("invalid_registry", f"Resource '{rid}' jobs must be a list of strings.")

        resources[rid] = ResourceSpec(
            id=rid,
            name=str(entry.get("name") or rid),
            description=str(entry.get("description") or ""),
            kind=kind,
            jobs=tuple(j.strip() for j in jobs_raw),
            path=res_path,
            readable=readable,
            writable=writable,
            max_bytes=max_bytes,
            schema=schema,
            semantic_validator=sem_val,
        )

    return ResourceRegistry(
        registry_path=reg_path,
        allowed_read_roots=read_roots,
        allowed_write_roots=write_roots,
        backup_dir=backup_dir,
        lock_dir=lock_dir,
        resources=resources,
        write_enabled=write_enabled,
        default_max_bytes=default_max,
    )


@contextmanager
def _exclusive_resource_lock(registry: ResourceRegistry, spec: ResourceSpec):
    """Acquire both in-process thread lock and cross-process file lock for one resource."""
    tlock = _get_thread_lock(spec.id)
    with tlock:
        lock_root = registry.lock_dir or spec.path.parent
        write_root = _find_containing_root(lock_root, registry.allowed_write_roots)
        if write_root is None:
            raise ResourceError("path_outside_root", "Lock directory is outside allowedWriteRoots.")
        _assert_no_symlinks_in_relative_path(write_root, lock_root)
        lock_root.mkdir(parents=True, exist_ok=True)
        lock_file = lock_root / f".{spec.id}.lock"
        _assert_no_symlinks_in_relative_path(write_root, lock_file)

        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(lock_file), flags, 0o600)
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            elif msvcrt is not None:
                # Ensure at least 1 byte exists for Windows byte-range lock
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\0")
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                elif msvcrt is not None:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(fd)


def _atomic_write_bytes(root: Path, target: Path, data: bytes, mode: int = 0o644) -> float:
    """Atomically write bytes to target inside root without following symlinks; preserve permissions."""
    _assert_no_symlinks_in_relative_path(root, target)
    parent = target.parent
    _assert_no_symlinks_in_relative_path(root, parent)
    parent.mkdir(parents=True, exist_ok=True)

    pid = os.getpid()
    tid = threading.get_ident()
    nonce = os.urandom(6).hex()
    tmp_path = parent / f".{target.name}.{pid}.{tid}.{nonce}.tmp"

    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY

    fd = os.open(str(tmp_path), flags, mode)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise ResourceError("io_error", "Short write while saving resource.")
            written += n
        os.fsync(fd)
        if os.name == "posix":
            os.fchmod(fd, mode)
    except Exception:
        try:
            os.close(fd)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
    else:
        os.close(fd)

    try:
        # Final symlink check right before atomic rename
        _assert_no_symlinks_in_relative_path(root, target)
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

    if os.name == "posix":
        try:
            dir_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass

    return float(os.lstat(target).st_mtime)


def _write_backup(registry: ResourceRegistry, spec: ResourceSpec, current_bytes: bytes) -> str | None:
    """Save a timestamped pre-write backup inside backupDir and prune old backups."""
    if registry.backup_dir is None:
        return None
    write_root = _find_containing_root(registry.backup_dir, registry.allowed_write_roots)
    if write_root is None:
        return None
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + f"-{int(time.time() * 1000) % 1000:03d}Z"
    backup_name = f"{spec.id}.{ts}.bak.json"
    backup_path = registry.backup_dir / backup_name
    _atomic_write_bytes(write_root, backup_path, current_bytes, mode=0o644)

    # Prune backups beyond MAX_BACKUPS_PER_RESOURCE
    prefix = f"{spec.id}."
    existing = sorted(
        p for p in registry.backup_dir.iterdir()
        if p.is_file() and not p.is_symlink() and p.name.startswith(prefix) and p.name.endswith(".bak.json")
    )
    for old in existing[:-MAX_BACKUPS_PER_RESOURCE]:
        try:
            old.unlink()
        except OSError:
            pass
    return backup_name


def _resource_metadata(registry: ResourceRegistry, spec: ResourceSpec) -> dict[str, Any]:
    read_root = _find_containing_root(spec.path, registry.allowed_read_roots)
    exists = False
    revision: str | None = None
    size_bytes: int | None = None
    updated_at: str | None = None
    read_error: str | None = None

    if read_root is not None and spec.readable:
        try:
            res = _read_file_safe(read_root, spec.path, spec.max_bytes)
            if res is not None:
                raw, mtime = res
                exists = True
                revision = _compute_revision(raw)
                size_bytes = len(raw)
                updated_at = _format_mtime(mtime)
        except ResourceError as exc:
            read_error = exc.code

    item: dict[str, Any] = {
        "id": spec.id,
        "name": spec.name,
        "description": spec.description,
        "kind": spec.kind,
        "jobs": list(spec.jobs),
        "readable": spec.readable,
        "writable": bool(spec.writable and registry.write_enabled),
        "configuredWritable": spec.writable,
        "exists": exists,
        "revision": revision,
        "sizeBytes": size_bytes,
        "updatedAt": updated_at,
        "maxBytes": spec.max_bytes,
        "hasSchema": spec.schema is not None,
    }
    if read_error:
        item["readError"] = read_error
    return item


def list_resources(kind: str | None = None, job: str | None = None) -> dict[str, Any]:
    """List all server-side registered resources with live revision and status metadata."""
    try:
        registry = load_registry()
        if kind is not None and kind not in VALID_KINDS:
            raise ResourceError("invalid_argument", f"kind must be one of: {', '.join(sorted(VALID_KINDS))}.")
        job_filter = job.strip().lower() if isinstance(job, str) and job.strip() else None

        items = []
        for spec in registry.resources.values():
            if kind is not None and spec.kind != kind:
                continue
            if job_filter is not None and not any(job_filter in j.lower() for j in spec.jobs):
                continue
            items.append(_resource_metadata(registry, spec))

        return {
            "ok": True,
            "resources": items,
            "count": len(items),
            "writeEnabled": registry.write_enabled,
        }
    except ResourceError as exc:
        return exc.as_dict()


def get_resource(
    resource_id: str,
    metadata_only: bool = False,
    include_schema: bool = False,
) -> dict[str, Any]:
    """Read one registered resource by stable resource_id."""
    try:
        registry = load_registry()
        if not isinstance(resource_id, str) or not RESOURCE_ID_RE.fullmatch(resource_id):
            raise ResourceError("invalid_resource_id", "resource_id has an invalid format.")
        spec = registry.resources.get(resource_id)
        if spec is None:
            raise ResourceError("resource_not_found", f"Unknown resource_id: '{resource_id}'.")
        if not spec.readable:
            raise ResourceError("forbidden", f"Resource '{resource_id}' is not readable.")

        read_root = _find_containing_root(spec.path, registry.allowed_read_roots)
        if read_root is None:
            raise ResourceError("path_outside_root", "Resource path is outside allowedReadRoots.")

        res = _read_file_safe(read_root, spec.path, spec.max_bytes)
        if res is None:
            out: dict[str, Any] = {
                "ok": True,
                "id": spec.id,
                "name": spec.name,
                "description": spec.description,
                "kind": spec.kind,
                "jobs": list(spec.jobs),
                "writable": bool(spec.writable and registry.write_enabled),
                "exists": False,
                "revision": None,
                "sizeBytes": None,
                "updatedAt": None,
            }
            if include_schema and spec.schema is not None:
                out["schema"] = spec.schema
            return out

        raw, mtime = res
        out = {
            "ok": True,
            "id": spec.id,
            "name": spec.name,
            "description": spec.description,
            "kind": spec.kind,
            "jobs": list(spec.jobs),
            "writable": bool(spec.writable and registry.write_enabled),
            "exists": True,
            "revision": _compute_revision(raw),
            "sizeBytes": len(raw),
            "updatedAt": _format_mtime(mtime),
        }

        if not metadata_only:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ResourceError("encoding_error", "Resource file is not valid UTF-8.") from exc
            if spec.kind in ("config", "status"):
                try:
                    # Use 'data' instead of 'content' to avoid ChatGPT's MCP client
                    # root-level "content" key collision bug (which drops payloads to {}).
                    out["data"] = json.loads(text)
                    out["mediaType"] = "application/json"
                except json.JSONDecodeError as exc:
                    raise ResourceError("invalid_json", f"Stored JSON resource is malformed: {exc.msg}") from exc
            else:
                out["data"] = text
                out["mediaType"] = "text/plain"

        if include_schema and spec.schema is not None:
            out["schema"] = spec.schema

        return out
    except ResourceError as exc:
        return exc.as_dict()


def update_resource(
    resource_id: str,
    expected_revision: str,
    content: dict[str, Any] | list[Any],
    dry_run: bool = False,
) -> dict[str, Any]:
    """Validate and atomically update one explicitly writable JSON config resource."""
    try:
        registry = load_registry()
        if not registry.write_enabled:
            raise ResourceError(
                "write_disabled",
                "Resource writes are disabled by server policy (OPENCLAW_ALLOW_RESOURCE_WRITE is not enabled).",
            )
        if not isinstance(resource_id, str) or not RESOURCE_ID_RE.fullmatch(resource_id):
            raise ResourceError("invalid_resource_id", "resource_id has an invalid format.")
        spec = registry.resources.get(resource_id)
        if spec is None:
            raise ResourceError("resource_not_found", f"Unknown resource_id: '{resource_id}'.")
        if not spec.writable or spec.kind != "config":
            raise ResourceError("read_only_resource", f"Resource '{resource_id}' is read-only and cannot be modified via MCP.")
        if not isinstance(expected_revision, str) or not REVISION_RE.fullmatch(expected_revision):
            raise ResourceError(
                "invalid_revision",
                "expected_revision is required and must be a valid 'sha256:<64-hex>' revision from openclaw_resource_get.",
            )

        write_root = _find_containing_root(spec.path, registry.allowed_write_roots)
        if write_root is None:
            raise ResourceError("path_outside_root", "Resource path is outside allowedWriteRoots.")

        # Pre-validate content before acquiring lock to fail fast on obvious schema errors
        new_bytes = validate_resource_content(spec, content)
        new_revision = _compute_revision(new_bytes)

        # Exclusive cross-process + in-process lock around revision check, backup, and atomic replace
        with _exclusive_resource_lock(registry, spec):
            existing = _read_file_safe(write_root, spec.path, spec.max_bytes)
            if existing is None:
                raise ResourceError(
                    "resource_missing",
                    f"Resource '{resource_id}' does not exist on disk and cannot be updated without an existing revision.",
                )
            current_bytes, current_mtime = existing
            current_revision = _compute_revision(current_bytes)

            if not hmac.compare_digest(expected_revision, current_revision):
                raise ResourceError(
                    "revision_conflict",
                    "Resource was modified concurrently; re-read with openclaw_resource_get before retrying.",
                    {
                        "expectedRevision": expected_revision,
                        "currentRevision": current_revision,
                    },
                )

            # Re-validate inside lock in case anything depends on state
            new_bytes = validate_resource_content(spec, content)
            new_revision = _compute_revision(new_bytes)

            # Treat semantically identical content as clean no-op
            is_noop = current_bytes == new_bytes
            if not is_noop:
                try:
                    current_parsed = json.loads(current_bytes.decode("utf-8"))
                    if current_parsed == content:
                        is_noop = True
                except Exception:
                    pass

            if is_noop:
                return {
                    "ok": True,
                    "valid": True,
                    "id": spec.id,
                    "updated": False,
                    "noop": True,
                    "wouldChange": False,
                    "dryRun": bool(dry_run),
                    "currentRevision": current_revision,
                    "previousRevision": current_revision,
                    "revision": current_revision,
                    "sizeBytes": len(current_bytes),
                    "updatedAt": _format_mtime(current_mtime),
                }

            if dry_run:
                return {
                    "ok": True,
                    "valid": True,
                    "id": spec.id,
                    "updated": False,
                    "noop": False,
                    "wouldChange": True,
                    "dryRun": True,
                    "currentRevision": current_revision,
                    "previousRevision": current_revision,
                    "nextRevision": new_revision,
                    "sizeBytes": len(new_bytes),
                }

            backup_name = _write_backup(registry, spec, current_bytes)
            new_mtime = _atomic_write_bytes(write_root, spec.path, new_bytes, mode=0o644)

            result: dict[str, Any] = {
                "ok": True,
                "valid": True,
                "id": spec.id,
                "updated": True,
                "noop": False,
                "wouldChange": True,
                "dryRun": False,
                "previousRevision": current_revision,
                "revision": new_revision,
                "sizeBytes": len(new_bytes),
                "updatedAt": _format_mtime(new_mtime),
            }
            if backup_name:
                result["backupCreated"] = backup_name
            return result
    except ResourceError as exc:
        return exc.as_dict()


# Forum registry and saga. These live alongside the atomic resource primitives
# because the NAS build recipe pins the set of imported application files.
TOPICS = "telegram-topics.config"
TOPIC_DATA = Path("/data")
TOPIC_LOCK = threading.Lock()
PROTECTED = {"general", "system"}
SECRET_PATTERN = re.compile(r"[0-9]{5,16}:[a-zA-Z0-9_-]{30,100}")


def check_topic(condition, code="TOPIC_INVALID"):
    if not condition:
        raise OpenClawError(code, "Topic operation blocked.")


def topic_name(name):
    return " ".join(unicodedata.normalize("NFKC", name).casefold().replace("\ufe0f", "").split())


def topic_audit(operation, phase, plan):
    logging.getLogger(__name__).warning("forum operation=%s phase=%s actor=%s plan=%s",
                                       operation, phase, digest(actor.get())[:12], digest(plan)[:16])


def route_thread(route, chat):
    if not isinstance(route, dict) or route.get("channel") not in (None, "telegram"):
        return None
    to = str(route.get("to", "")).removeprefix("telegram:")
    match = TELEGRAM_TOPIC_ADDRESS_RE.fullmatch(to)
    if match and match[1] == chat:
        return int(match[2])
    if to == chat and str(route.get("threadId", "")).isdigit():
        return int(route["threadId"])
    return None


def read_forum(client):
    resource = get_resource(TOPICS)
    check_topic(resource.get("ok") and resource.get("exists"), "REGISTRY_UNAVAILABLE")
    spec = load_registry().resources[TOPICS]
    check_topic(spec.semantic_validator == "telegram-topics-v1" and
                spec.path == Path(os.environ["OPENCLAW_TELEGRAM_TOPICS_FILE"]), "REGISTRY_MISMATCH")
    validate_resource_content(spec, resource["data"])
    groups = resource["data"]["groups"]
    authorized = {v for v in client.config.allowed_telegram_chat_ids if TELEGRAM_SUPERGROUP_RE.fullmatch(v)}
    check_topic(len(groups) == 1 and groups[0]["enabled"] and
                authorized == {groups[0]["chatId"]}, "FORUM_NOT_AUTHORIZED")
    group = groups[0]
    entries = client.config.telegram_topics.by_id
    check_topic(len(entries) == len(group["topics"]) and all(
        t["id"] in entries and (entries[t["id"]].chat_id, entries[t["id"]].thread_id,
                                entries[t["id"]].name, entries[t["id"]].enabled) ==
        (group["chatId"], t["threadId"], t["name"], t["enabled"]) for t in group["topics"]
    ), "REGISTRY_MISMATCH")
    return resource


async def forum_jobs(client):
    jobs = {}
    snapshot = None
    while True:
        page = await client.rpc("cron.list", {"includeDisabled": True, "limit": 200, "offset": len(jobs)})
        if jobs:
            check_topic(snapshot and snapshot == page.get("snapshotRevision"), "CRON_CONFLICT")
        snapshot = page.get("snapshotRevision")
        for job in page["jobs"]:
            check_topic(job["id"] not in jobs and job.get("configRevision"), "CRON_CONFLICT")
            jobs[job["id"]] = job
        if not page.get("hasMore"):
            check_topic(len(jobs) == page.get("total", len(jobs)), "CRON_INCOMPLETE")
            return jobs
        check_topic(page["jobs"] and len(jobs) < 10000, "CRON_INCOMPLETE")


def observed_threads(status, chat):
    result = {}
    sessions = status.get("sessions") or {}
    for source in [sessions, *sessions.get("byAgent", [])]:
        for row in source.get("recent", []):
            match = re.search(r":telegram:group:" + re.escape(chat) + r":topic:([0-9]+)$", row.get("key", ""))
            if match:
                key = int(match[1])
                result[key] = max(result.get(key, 0), row.get("updatedAt") or 0)
    return result


class ForumWorkflow:
    def __init__(self):
        self.client = OpenClawClient(OpenClawConfig.from_env())
        self.resource = read_forum(self.client)
        self.group = self.resource["data"]["groups"][0]
        self.chat = self.group["chatId"]
        self.topics = {t["id"]: t for t in self.group["topics"]}
        self.path = TOPIC_DATA / ("forum-" + digest(self.chat) + ".json")
        self.state = {"creates": {}, "observations": {}, "assignments": {}, "renames": {}}
        try:
            self.state = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            pass
        self.completed = []

    def save(self):
        _atomic_write_bytes(TOPIC_DATA, self.path, json.dumps(self.state).encode(), 0o600)

    async def load(self):
        snap = await self.client._model_rpc("config.get")
        cfg = snap["sourceConfig"]
        telegram = cfg["channels"]["telegram"]
        groups = telegram.get("groups", {})
        self.authorized = (telegram.get("enabled", True) and telegram.get("groupPolicy") == "allowlist"
                           and self.chat in groups and "*" not in groups
                           and groups[self.chat].get("enabled", True))
        self.config_hash = snap["hash"]
        check_topic(bool(self.config_hash), "VERIFY_OPENCLAW")
        self.overrides = groups.get(self.chat, {}).get("topics", {})
        self.models = cfg["channels"].get("modelByChannel", {}).get("telegram", {})
        self.jobs = await forum_jobs(self.client)
        self.observed = observed_threads(await self.client.rpc("status"), self.chat)
        self.links = {}
        for jid, job in self.jobs.items():
            dest = job.get("delivery") or {}
            for kind, route in (("delivery", dest), ("failureAlert", job.get("failureAlert")),
                                ("failureDestination", dest.get("failureDestination"))):
                tid = route_thread(route, self.chat)
                if kind == "delivery" and dest.get("mode") == "none":
                    tid = self.state["assignments"].get(jid)
                    kind = "pending"
                if tid:
                    self.links.setdefault(tid, []).append({
                        "id": jid, "name": job["name"], "via": kind,
                        "active": kind != "pending" and job.get("enabled") is not False,
                        "revision": job["configRevision"],
                    })
        self.revision = digest([self.resource["revision"], self.config_hash, self.state,
                                {k: v["configRevision"] for k, v in self.jobs.items()}])

    def protected(self, tid):
        return (tid == 1 or str(tid) in self.overrides or f"{self.chat}:topic:{tid}" in self.models
                or any(t["threadId"] == tid and (t.get("isGeneral") or t["id"] in PROTECTED)
                       for t in self.topics.values())
                or any((self.jobs[j["id"]].get("declarationKey") or "").startswith("heartbeat:")
                       for j in self.links.get(tid, [])))

    async def inventory(self, include_icons):
        known = {t["threadId"] for t in self.topics.values()}
        names = [topic_name(t["name"]) for t in self.topics.values()]
        issues = []
        if not self.authorized:
            issues.append("OPENCLAW_GROUP_POLICY")
        if len(set(names)) != len(names):
            issues.append("DUPLICATE_NAME")
        if self.links.keys() - known:
            issues.append("UNREGISTERED_DELIVERY")
        if any(jid not in self.jobs or (self.jobs[jid].get("delivery") or {}).get("mode") != "none"
               for jid in self.state["assignments"]):
            issues.append("STALE_PENDING_ASSIGNMENT")
        if self.state["creates"] or self.state["renames"]:
            issues.append("RECOVERY_PENDING")
        result = dict(revision=self.revision, registryRevision=self.resource["revision"],
                      consistent=not issues, issues=issues, completeTelegramList=False,
                      writable=self.resource["writable"] and self.client.config.allow_write and self.authorized,
                      pendingCreates=self.state["creates"], pendingRenames=self.state["renames"],
                      topics=[], unregistered=[])
        for tid in sorted(known | self.observed.keys() | self.links.keys()):
            item = dict(threadId=tid, jobs=self.links.get(tid, []), protected=self.protected(tid),
                        openClawRecentSessionAt=self.observed.get(tid),
                        lastTelegramObservation=self.state["observations"].get(str(tid)))
            if tid in known:
                row = next(t for t in self.topics.values() if t["threadId"] == tid)
                result["topics"].append(dict(item, slug=row["id"], name=row["name"],
                                             enabled=row["enabled"], source="registry"))
            else:
                result["unregistered"].append(item)
        try:
            check_topic(self.authorized, "OPENCLAW_GROUP_POLICY")
            bot = TelegramForum(self.chat)
            result["permissions"] = await bot.permissions(self.client)
            if include_icons:
                result["icons"] = await bot.icons()
        except OpenClawError as exc:
            result.setdefault("permissions", {"can_manage_topics": None})
            result["telegramError"] = exc.code
        return result

    def candidate(self, op, slug, name, tid):
        data = deepcopy(self.resource["data"])
        rows = data["groups"][0]["topics"]
        if op in {"create", "register"}:
            check_topic(tid not in {t["threadId"] for t in rows}, "THREAD_CONFLICT")
            rows.append(dict(id=slug, name=name, threadId=tid, enabled=True, isGeneral=False))
        elif op == "rename":
            next(t for t in rows if t["id"] == slug)["name"] = name
        elif op == "unregister":
            rows.remove(self.topics[slug])
        validate_resource_content(load_registry().resources[TOPICS], data)
        return data

    def preview_client(self, slug, name, tid):
        registry = deepcopy(self.client.config.telegram_topics)
        entry = TelegramTopicEntry(slug, name, self.group["id"], self.group["name"], self.chat, tid, True)
        registry.by_id[slug] = entry
        registry.by_chat_thread[self.chat, tid] = entry
        return OpenClawClient(replace(self.client.config, telegram_topics=registry))

    async def verify(self, expected):
        self.client = OpenClawClient(OpenClawConfig.from_env())
        current = read_forum(self.client)
        check_topic(current["data"] == expected, "VERIFY_REGISTRY")
        snap = await self.client._model_rpc("config.get")
        check_topic(snap["hash"] == self.config_hash, "VERIFY_OPENCLAW")
        return current["revision"]


    async def job_steps(self, client, op, slug, tid, options, dry):
        steps = []
        activate = options["activate_delivery"]
        for jid in options["job_ids"]:
            job = self.jobs.get(jid)
            check_topic(job and not (job.get("declarationKey") or "").startswith("heartbeat:")
                        and job["payload"]["kind"] == "agentTurn", "JOB_PROTECTED")
            route = job.get("delivery") or {}
            old = route_thread(route, self.chat)
            pending = self.state["assignments"].get(jid)
            live = route.get("mode") == "announce"
            if live:
                check_topic(old and old in {t["threadId"] for t in self.topics.values()}
                            and not self.protected(old), "PROTECTED_ROUTE")
            else:
                check_topic(route.get("mode") == "none", "UNSUPPORTED_ROUTE")
            check_topic(not route.get("completionDestination") and not route.get("accountId"),
                        "UNSUPPORTED_ROUTE")
            patch = {}
            if op == "unassign":
                check_topic((old if live else pending) == tid, "JOB_NOT_ASSIGNED")
                if live:
                    patch["delivery"] = {"mode": "none"}
                target = None
            else:
                target = tid
                if (live or activate) and (not live or old != tid):
                    patch["delivery"] = {"mode": "announce", "channel": "telegram", "target": slug}
                if options["enable_jobs"] and not job["enabled"]:
                    patch["enabled"] = True
            if patch:
                await client.cron_update(job_id=jid, patch=patch, expected_config_revision=job["configRevision"],
                                         dry_run=dry)
            delivery_on = bool(target and (live or activate))
            step = dict(id=jid, name=job["name"], previousThreadId=old if live else pending,
                        delivery=delivery_on, enabled=patch.get("enabled", job["enabled"]),
                        previouslyEnabled=job["enabled"], previousDelivery=live,
                        wildcardTools="*" in job["payload"].get("toolsAllow", []))
            steps.append(step)
            if not dry:
                if not patch:
                    current = await client.rpc("cron.get", {"id": jid})
                    check_topic(current.get("configRevision") == job["configRevision"], "CRON_CONFLICT")
                if target and not delivery_on:
                    self.state["assignments"][jid] = tid
                else:
                    self.state["assignments"].pop(jid, None)
                self.save()
                self.completed.append(jid)
        new = options["new_job"]
        if new is not None:
            check_topic(new and not set(new) - {"name", "agent_id", "payload", "schedule", "description",
                                                "wake_mode", "delete_after_run"}
                        and new.get("payload", {}).get("kind") == "agentTurn", "INVALID_NEW_JOB")
            args = dict(new, enabled=options["enable_jobs"],
                        delivery={"mode": "announce", "channel": "telegram", "target": slug}
                        if activate else {"mode": "none"},
                        declaration_key="ck-mcp:forum:" + digest([self.chat, slug, new])[:32])
            check_topic(not any(j.get("declarationKey") == args["declaration_key"] or
                                j["name"] == new.get("name") for j in self.jobs.values()), "JOB_CONFLICT")
            params = await client.prepare_cron_add(**args)
            _validate_full_job(params, client.config)
            steps.append(dict(newJob=new["name"], enabled=args["enabled"], delivery=activate,
                              schedule=params["schedule"], agent=params.get("agentId")))
            if not dry:
                created = await client.rpc("cron.add", params)
                jid = created.get("job", created)["id"]
                stored = await client.rpc("cron.get", {"id": jid})
                dest = stored.get("delivery", {})
                check_topic(stored["id"] == jid and stored["enabled"] == args["enabled"]
                            and stored.get("declarationKey") == args["declaration_key"]
                            and dest.get("mode") == args["delivery"]["mode"]
                            and (not activate or route_thread(dest, self.chat) == tid), "VERIFY_NEW_JOB")
                if not activate:
                    self.state["assignments"][jid] = tid
                    self.save()
                self.completed.append(jid)
        return steps

    async def change(self, options):
        self.client._require_write_enabled()
        check_topic(self.resource["writable"], "RESOURCE_WRITE_DISABLED")
        check_topic(self.authorized, "OPENCLAW_GROUP_POLICY")
        op, slug, name = options["operation"], options["slug"], options["name"]
        dry, plan = options["dry_run"], options["plan_id"]
        ids = options["job_ids"]
        check_topic(len(ids) <= 20 and len(set(ids)) == len(ids))
        check_topic(op in {"create", "register", "rename", "close", "reopen", "unregister", "assign", "unassign"})
        check_topic(TELEGRAM_SLUG_RE.fullmatch(slug) and not slug.isdigit()
                    and slug not in PROTECTED, "PROTECTED_TOPIC")
        check_topic((dry and plan is None) or (not dry and plan and options["expected_revision"]), "PLAN_REQUIRED")
        check_topic(options["expected_revision"] in (None, self.revision), "REVISION_CONFLICT")
        check_topic(not options["confirm_active"] or op == "close")
        check_topic(not options["icon_id"] or op == "create")
        check_topic((options["thread_id"] is not None) == (op == "register"))
        check_topic((name is not None) == (op in {"create", "register", "rename"}))
        check_topic(op in {"create", "register", "assign", "unassign"} or not ids)
        check_topic(op not in {"assign", "unassign"} or ids or (op == "assign" and options["new_job"]))
        check_topic(options["new_job"] is None or op in {"create", "assign"})
        check_topic(not (options["activate_delivery"] or options["enable_jobs"]) or
                    (op != "unassign" and (ids or options["new_job"])))
        check_topic(not options["enable_jobs"] or options["activate_delivery"])
        creates = self.state["creates"]
        renames = self.state["renames"]
        pending = creates.get(slug)
        entry = self.topics.get(slug)
        adding = op in {"create", "register"}
        # Crash between atomic registry replacement and clearing the journal.
        persisted = bool(entry and (pending or slug in renames) and entry["name"] == name)
        check_topic((entry is None) == adding or (adding and persisted), "SLUG_CONFLICT")
        if name is not None:
            check_topic(name == name.strip() and 1 <= len(name) <= 120 and topic_name(name)
                        and not SECRET_PATTERN.search(name)
                        and not any(unicodedata.category(c) in {"Cc", "Cs"} for c in name))
            check_topic(not any(topic_name(t["name"]) == topic_name(name)
                                for t in self.topics.values() if not (persisted and t is entry)), "NAME_CONFLICT")
            check_topic(not any(k != slug and topic_name(v["name"]) == topic_name(name)
                                for k, v in {**creates, **renames}.items()), "PENDING_CONFLICT")
        if pending:
            check_topic(pending["name"] == name, "RECOVERY_CONFLICT")
            if pending["outcome"] == "nameMismatch":
                check_topic(op == "register" and options["thread_id"] == pending["threadId"], "VERIFY_CREATED_NAME")
            elif pending.get("threadId"):
                check_topic(op == "create" and not options["icon_id"], "RESUME_CREATE")
            else:
                check_topic(op == "register" and (persisted or
                            self.observed.get(options["thread_id"], 0) >= int(pending["startedAt"] * 1000)),
                            "CREATE_UNKNOWN_RECONCILE")
        if slug in renames:
            check_topic(op == "rename" and name == renames[slug]["name"]
                        and entry["threadId"] == renames[slug]["threadId"], "RESUME_RENAME")
        if op == "create":
            check_topic(not pending or pending["outcome"] == "created", "CREATE_UNKNOWN_RECONCILE")
            tid = (pending or {}).get("threadId")
        elif op == "register":
            tid = options["thread_id"]
        else:
            tid = entry["threadId"]
        if persisted:
            check_topic(tid == entry["threadId"], "RECOVERY_CONFLICT")
        if tid is not None:
            check_topic(type(tid) is int and 1 < tid <= 2147483647 and not self.protected(tid),
                        "PROTECTED_TOPIC")
            check_topic(not any(k != slug and v.get("threadId") == tid for k, v in creates.items()),
                        "PENDING_CONFLICT")
        links = self.links.get(tid, [])
        active = [j for j in links if j["active"]]
        check_topic(op != "unregister" or not links, "TOPIC_IN_USE")
        if op == "close" and active and not dry:
            check_topic(options["confirm_active"], "CONFIRM_ACTIVE_REQUIRED")
        if op == "assign" or (op == "register" and ids):
            check_topic((not entry or entry["enabled"]) and
                        self.state["observations"].get(str(tid), {}).get("status") != "closed", "TOPIC_CLOSED")
        remote = op in {"create", "rename", "close", "reopen"} and not pending and slug not in renames
        permissions = None
        if remote:
            bot = TelegramForum(self.chat)
            permissions = await bot.permissions(self.client)
            check_topic(permissions["can_manage_topics"], "CAN_MANAGE_TOPICS_REQUIRED")
            if options["icon_id"]:
                check_topic(options["icon_id"] in {row["id"] for row in await bot.icons()}, "INVALID_ICON")
        # A local placeholder validates schema, size and cron policy without predicting Telegram's ID.
        preview_tid = tid or next(n for n in range(2147483647, 2147483000, -1)
                                  if all(t["threadId"] != n for t in self.topics.values()))
        candidate = self.resource["data"] if persisted else self.candidate(op, slug, name, preview_tid)
        if candidate != self.resource["data"]:
            result = update_resource(TOPICS, self.resource["revision"], candidate, dry_run=True)
            check_topic(result.get("ok"), "REGISTRY_PREFLIGHT")
        preview = self.preview_client(slug, name, preview_tid) if adding else self.client
        steps = await self.job_steps(preview, op, slug, preview_tid, options, True)
        intent = ["forum", self.revision, permissions, steps, active,
                  {k: v for k, v in options.items() if k not in
                   {"expected_revision", "plan_id", "dry_run", "confirm_active"}}]
        if dry:
            key, expires = ticket(intent)
            topic_audit(op, "planned", key)
            return dict(dryRun=True, plan_id=key, expiresAt=expires, expected_revision=self.revision,
                        operation=op, slug=slug, name=name or entry["name"], threadId=tid, jobs=steps,
                        telegramWrite=remote, permissions=permissions, activeDeliveries=active,
                        requiresConfirmActive=bool(active and op == "close"),
                        recovery=bool(pending or slug in renames), icon_id=options["icon_id"])
        ticket(intent, plan, consume=True)
        topic_audit(op, "applying", plan)
        check_topic(get_resource(TOPICS, metadata_only=True).get("revision") == self.resource["revision"],
                    "REVISION_CONFLICT")
        latest = await self.client._model_rpc("config.get")
        check_topic(latest["hash"] == self.config_hash, "REVISION_CONFLICT")
        if op in {"close", "unregister"}:
            latest_jobs = await forum_jobs(self.client)
            check_topic({k: v["configRevision"] for k, v in latest_jobs.items()} ==
                        {k: v["configRevision"] for k, v in self.jobs.items()}, "CRON_CONFLICT")
        if remote:
            await self.telegram_step(bot, op, slug, name, tid, options["icon_id"])
            if op == "create":
                tid = creates[slug]["threadId"]
                candidate = self.candidate(op, slug, name, tid)
        if candidate != self.resource["data"]:
            result = update_resource(TOPICS, self.resource["revision"], candidate)
            check_topic(result.get("ok"), "REGISTRY_WRITE_FAILED")
        revision = await self.verify(candidate)
        if adding:
            creates.pop(slug, None)
        if op == "rename":
            renames.pop(slug, None)
        self.save()
        self.completed.append("registryVerified")
        self.verified_thread = tid
        await self.job_steps(self.client, op, slug, tid, options, False)
        topic_audit(op, "verified", plan)
        return dict(dryRun=False, operation=op, slug=slug, threadId=tid,
                    registryRevision=revision, completed=self.completed)

    async def telegram_step(self, bot, op, slug, name, tid, icon):
        if op == "create":
            creates = self.state["creates"]
            creates[slug] = {"name": name, "outcome": "unknown", "startedAt": time.time()}
            self.save()  # A crash or lost response must block a second create, even after restart.
            try:
                result = await bot.call("createForumTopic", name=name,
                                        **({"icon_custom_emoji_id": icon} if icon else {}))
            except OpenClawError as exc:
                if exc.code == "TELEGRAM_REJECTED":
                    del creates[slug]
                    self.save()
                raise
            tid = result.get("message_thread_id") if isinstance(result, dict) else None
            check_topic(type(tid) is int and 1 < tid <= 2147483647, "TELEGRAM_UNKNOWN")
            creates[slug].update(threadId=tid, outcome="created" if result.get("name") == name else "nameMismatch")
            self.save()  # Persist the real ID before any registry validation or write.
            check_topic(result.get("name") == name, "TELEGRAM_NAME_MISMATCH")
        else:
            method = {"rename": "editForumTopic", "close": "closeForumTopic", "reopen": "reopenForumTopic"}[op]
            result = await bot.call(method, message_thread_id=tid, **({"name": name} if name else {}))
            check_topic(result is True, "TELEGRAM_UNKNOWN")
            if op == "rename":
                self.state["renames"][slug] = dict(threadId=tid, name=name)
        observation = self.state["observations"].setdefault(str(tid), {})
        if op != "rename":
            observation.update(status="closed" if op == "close" else "open", statusAt=time.time())
        if name:
            observation.update(name=name, nameAt=time.time())
        self.save()
        self.completed.append("telegram")


async def forum_dispatch(options=None, include_icons=False):
    workflow = None
    locked = False
    try:
        if options is not None:
            check_topic(actor.get(), "OAUTH_REQUIRED")
            locked = TOPIC_LOCK.acquire(blocking=False)
            check_topic(locked, "TOPIC_BUSY")
        workflow = ForumWorkflow()
        await workflow.load()
        response = await (workflow.change(options) if options is not None else workflow.inventory(include_icons))
        return json.loads(SECRET_PATTERN.sub("[REDACTED]", json.dumps(dict(ok=True, **response))))
    except Exception as exc:
        code = exc.code if isinstance(exc, (OpenClawError, ResourceError)) else "TOPIC_UNAVAILABLE"
        result = {"ok": False, "error": {"code": code}}
        if options is not None:
            topic_audit("request", code, options["plan_id"])
            if workflow:
                result["completed"] = workflow.completed
                if hasattr(workflow, "verified_thread"):
                    result["threadId"] = workflow.verified_thread
                    result["reconcileJobsBeforeRetry"] = True
                record = workflow.state["creates"].get(options["slug"])
                if record:
                    result["creation"] = {"outcome": record["outcome"], "threadId": record.get("threadId")}
        if code == "CAN_MANAGE_TOPICS_REQUIRED":
            result["setup"] = "Grant the existing forum bot only Manage Topics as administrator."
        return result
    finally:
        if locked:
            TOPIC_LOCK.release()
