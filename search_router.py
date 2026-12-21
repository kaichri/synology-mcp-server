"""Multi-provider search router, capability matrix, gates, breakers, and telemetry.

Implements CK MCP v0.5.0 explicit single-provider search, aggregation of two or
three independent providers, persistent budget reservation, strict date/domain
filtering and the optional keyless auto-fallback.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import ipaddress
import itertools
import json
import logging
import math
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable
import weakref

from exa_provider import (
    Config as ExaConfig,
    DEADLINE_RESERVE_SECONDS,
    Deadline,
    ExaError,
    ExaRouter,
    SearchRequest,
    _instant,
    domain_matches,
    published_window,
)
from search_merge import PROVIDER_ORDER, merge_and_rank
from search_providers import (
    DEEPSEEK_OPERATOR_CONFLICT_RE,
    MAX_DEEPSEEK_QUERY_CHARS,
    MAX_TEXT_CHARS,
    MAX_URL_CHARS,
    Capabilities,
    DeepSeekSearchAdapter,
    ParallelKeylessAdapter,
    SearchAdapter,
    SearchProviderError,
    TavilyKeylessAdapter,
    _normalize_row,
    build_deepseek_query,
)
from search_usage import (
    DEEPSEEK_COST_MICROUSD,
    DEFAULT_USAGE_DB,
    ReservationRequest,
    SearchUsageLedger,
)

_log = logging.getLogger("ck_mcp.search")

ALL_PROVIDERS = frozenset(PROVIDER_ORDER)
EXA_PROVIDERS = frozenset({"exa_direct", "exa_remote_mcp"})
NEW_PROVIDERS = frozenset({"deepseek", "tavily_keyless", "parallel_keyless"})
KEYLESS_PROVIDERS = frozenset({"tavily_keyless", "parallel_keyless"})

MULTI_TOTAL_SECONDS = 30.0
MULTI_CONCURRENCY = 2
SLOT_WAIT_SECONDS = 2.0
PROVIDER_CONCURRENCY: dict[str, int] = {
    "deepseek": 2,
    "tavily_keyless": 1,
    "parallel_keyless": 1,
}
MAX_ENVELOPE_CHARS = 60_000
PROBE_LEASE_SECONDS = 35.0
CONSECUTIVE_FAILURE_THRESHOLD = 3

AUTO_FALLBACK_ELIGIBLE_EXA_CODES = frozenset({
    "EXA_TIMEOUT",
    "EXA_RATE_LIMITED",
    "EXA_UNAVAILABLE",
    "EXA_QUOTA_EXHAUSTED",
})

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SIMPLE_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def search_multi_enabled() -> bool:
    """Fast check for tools/list visibility; invalid values stay disabled."""
    return os.getenv("SEARCH_MULTI_ENABLED", "").strip().lower() == "true"


def _parse_bool_env(name: str, default: bool = False) -> tuple[bool, bool]:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default, True
    if raw == "true":
        return True, True
    if raw == "false":
        return False, True
    return default, False


def _parse_int_env(name: str, default: int, low: int, high: int) -> tuple[int, bool]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default, True
    try:
        value = int(raw)
    except ValueError:
        return default, False
    if not low <= value <= high:
        return default, False
    return value, True


def _parse_usd_limit_env(name: str, default: float, max_usd: float) -> tuple[int, bool]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return int(round(default * 1_000_000)), True
    try:
        value = float(raw)
    except ValueError:
        return int(round(default * 1_000_000)), False
    if not math.isfinite(value) or value <= 0.0 or value > max_usd:
        return int(round(default * 1_000_000)), False
    return int(round(value * 1_000_000)), True


def _load_key_file(path_str: str) -> str:
    cleaned = path_str.strip()
    if not cleaned:
        return ""
    try:
        raw = Path(cleaned).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ""
    key = raw.strip()
    if not key or any(ord(c) < 32 or ord(c) > 126 for c in key):
        return ""
    return key


@dataclass(frozen=True)
class SearchConfig:
    multi_enabled: bool = False
    aggregation_enabled: bool = False
    grants: frozenset[tuple[str, str]] = frozenset()
    auto_fallbacks: tuple[str, ...] = ()
    deepseek_key: str = field(default="", repr=False)
    deepseek_daily_limit: int = 50
    deepseek_monthly_limit: int = 1000
    paid_monthly_limit_microusd: int = 750_000
    usage_database: str = DEFAULT_USAGE_DB
    config_error: bool = False
    config_error_reason: str | None = None

    @classmethod
    def from_env(cls) -> SearchConfig:
        error_reason: str | None = None

        multi_enabled, ok = _parse_bool_env("SEARCH_MULTI_ENABLED", False)
        if not ok:
            error_reason = error_reason or "invalid_search_multi_enabled"

        aggregation_enabled, ok = _parse_bool_env("SEARCH_AGGREGATION_ENABLED", False)
        if not ok:
            error_reason = error_reason or "invalid_search_aggregation_enabled"

        grants_set: set[tuple[str, str]] = set()
        raw_grants = os.getenv("SEARCH_PROVIDER_GRANTS", "").strip()
        if raw_grants:
            for item in raw_grants.split(","):
                entry = item.strip()
                if not entry:
                    continue
                if ":" not in entry:
                    error_reason = error_reason or "invalid_provider_grants"
                    break
                prov, digest = entry.split(":", 1)
                prov = prov.strip().lower()
                digest = digest.strip()
                if prov not in NEW_PROVIDERS or not _SHA256_RE.fullmatch(digest):
                    error_reason = error_reason or "invalid_provider_grants"
                    break
                grants_set.add((prov, digest))

        fallbacks: list[str] = []
        raw_fb = os.getenv("SEARCH_AUTO_FALLBACKS", "").strip()
        if raw_fb:
            entries = [e.strip().lower() for e in raw_fb.split(",") if e.strip()]
            if len(entries) > 1 or any(e not in KEYLESS_PROVIDERS for e in entries):
                error_reason = error_reason or "invalid_auto_fallbacks"
            else:
                fallbacks = entries

        daily_limit, ok = _parse_int_env("DEEPSEEK_SEARCH_DAILY_LIMIT", 50, 1, 100)
        if not ok:
            error_reason = error_reason or "invalid_deepseek_daily_limit"

        monthly_limit, ok = _parse_int_env("DEEPSEEK_SEARCH_MONTHLY_LIMIT", 1000, 1, 3000)
        if not ok:
            error_reason = error_reason or "invalid_deepseek_monthly_limit"

        paid_microusd, ok = _parse_usd_limit_env("SEARCH_PAID_MONTHLY_LIMIT_USD", 0.75, 2.25)
        if not ok:
            error_reason = error_reason or "invalid_paid_monthly_limit"

        usage_db = os.getenv("SEARCH_USAGE_DATABASE", DEFAULT_USAGE_DB).strip() or DEFAULT_USAGE_DB
        deepseek_key = _load_key_file(os.getenv("DEEPSEEK_SEARCH_API_KEY_FILE", ""))

        return cls(
            multi_enabled=multi_enabled,
            aggregation_enabled=aggregation_enabled,
            grants=frozenset(grants_set),
            auto_fallbacks=tuple(fallbacks),
            deepseek_key=deepseek_key,
            deepseek_daily_limit=daily_limit,
            deepseek_monthly_limit=monthly_limit,
            paid_monthly_limit_microusd=paid_microusd,
            usage_database=usage_db,
            config_error=error_reason is not None,
            config_error_reason=error_reason,
        )


def capabilities_for(config: SearchConfig) -> dict[str, Capabilities]:
    return {
        "exa_direct": Capabilities(
            index_family="exa",
            dates=True,
            max_domains=20,
            domain_paths=True,
            paid_microusd=0,
            timeout=25.0,
            limits=(0, 0, 0),
        ),
        "exa_remote_mcp": Capabilities(
            index_family="exa",
            dates=False,
            max_domains=0,
            domain_paths=False,
            paid_microusd=0,
            timeout=25.0,
            limits=(0, 0, 0),
        ),
        "deepseek": Capabilities(
            index_family="deepseek",
            dates=True,
            max_domains=10,
            domain_paths=False,
            paid_microusd=DEEPSEEK_COST_MICROUSD,
            timeout=15.0,
            limits=(10, config.deepseek_daily_limit, config.deepseek_monthly_limit),
        ),
        "tavily_keyless": Capabilities(
            index_family="tavily",
            dates=False,
            max_domains=20,
            domain_paths=False,
            paid_microusd=0,
            timeout=10.0,
            limits=(5, 100, 1000),
        ),
        "parallel_keyless": Capabilities(
            index_family="parallel",
            dates=False,
            max_domains=1,
            domain_paths=False,
            paid_microusd=0,
            timeout=15.0,
            limits=(5, 100, 1000),
        ),
    }


class ProviderBreaker:
    """Per-provider circuit breaker with half-open probe lease (M1 §4.5)."""

    def __init__(self, *, is_keyless: bool = False, clock: Callable[[], float] = time.monotonic) -> None:
        self.is_keyless = is_keyless
        self.clock = clock
        self._until = 0.0
        self._code: str | None = None
        self._consecutive = 0
        self._probe: tuple[int, float] | None = None
        self._tokens = itertools.count(1)
        self._lock = threading.Lock()

    def check(self) -> int | None:
        """Raise SearchProviderError(SEARCH_PROVIDER_COOLDOWN) while open; return probe token if half-open."""
        with self._lock:
            now = self.clock()
            if now < self._until:
                raise SearchProviderError("SEARCH_PROVIDER_COOLDOWN", reason="provider_circuit_open")
            if self._code is None:
                return None
            if self._probe is not None and now < self._probe[1]:
                raise SearchProviderError("SEARCH_PROVIDER_COOLDOWN", reason="provider_circuit_open")
            token = next(self._tokens)
            self._probe = (token, now + PROBE_LEASE_SECONDS)
            return token

    def record(self, error: SearchProviderError) -> None:
        if error.code in ("SEARCH_PROVIDER_COOLDOWN", "SEARCH_PROVIDER_REJECTED"):
            return
        with self._lock:
            cooldown: float | None = None
            if error.code in ("SEARCH_PROVIDER_QUOTA_EXHAUSTED", "SEARCH_PROVIDER_AUTH_ERROR"):
                cooldown = 3600.0
            elif error.code == "SEARCH_PROVIDER_RATE_LIMITED":
                cooldown = float(error.retry_after) if error.retry_after else 60.0
                cooldown = max(1.0, min(cooldown, 3600.0))
            elif error.code == "SEARCH_PROVIDER_INVALID_RESPONSE" and self.is_keyless:
                cooldown = 3600.0
            elif error.code in ("SEARCH_PROVIDER_TIMEOUT", "SEARCH_PROVIDER_UNAVAILABLE"):
                self._consecutive += 1
                if self._consecutive >= CONSECUTIVE_FAILURE_THRESHOLD:
                    cooldown = 120.0
            if cooldown is not None:
                until = self.clock() + cooldown
                if until >= self._until:
                    self._until = until
                    self._code = error.code
                self._consecutive = 0
                self._probe = None

    def succeed(self, probe: int | None) -> None:
        with self._lock:
            self._consecutive = 0
            if probe is not None and self._probe is not None and self._probe[0] == probe:
                self._until = 0.0
                self._code = None
                self._probe = None

    def release(self, probe: int | None) -> None:
        with self._lock:
            if probe is not None and self._probe is not None and self._probe[0] == probe:
                self._probe = None


_breakers: dict[str, ProviderBreaker] = {}
_breakers_lock = threading.Lock()


def shared_breaker(provider: str) -> ProviderBreaker:
    with _breakers_lock:
        if provider not in _breakers:
            _breakers[provider] = ProviderBreaker(is_keyless=provider in KEYLESS_PROVIDERS)
        return _breakers[provider]


def reset_breakers() -> None:
    with _breakers_lock:
        _breakers.clear()


_loop_semaphores: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, tuple[asyncio.Semaphore, dict[str, asyncio.Semaphore]]
] = weakref.WeakKeyDictionary()


def _get_semaphores() -> tuple[asyncio.Semaphore, dict[str, asyncio.Semaphore]]:
    loop = asyncio.get_running_loop()
    pair = _loop_semaphores.get(loop)
    if pair is None:
        pair = (
            asyncio.Semaphore(MULTI_CONCURRENCY),
            {name: asyncio.Semaphore(limit) for name, limit in PROVIDER_CONCURRENCY.items()},
        )
        _loop_semaphores[loop] = pair
    return pair


def _is_simple_host(domain: str) -> bool:
    if not domain or "/" in domain or "*" in domain or ":" in domain:
        return False
    try:
        ipaddress.ip_address(domain)
        return False
    except ValueError:
        pass
    return bool(_SIMPLE_HOST_RE.fullmatch(domain))


def check_filter_capabilities(
    providers: list[str],
    request: SearchRequest,
    caps_map: dict[str, Capabilities],
    filters_echo: dict | None,
) -> dict[str, list[str]]:
    """Return mapping of provider -> list of unsupported filter names (empty if all supported)."""
    unsupported: dict[str, list[str]] = {}
    has_freshness = bool(filters_echo and filters_echo.get("freshness"))
    has_date_after = bool(filters_echo and filters_echo.get("date_after"))
    has_date_before = bool(filters_echo and filters_echo.get("date_before"))
    has_any_date = bool(
        request.start_published_date or request.end_published_date or has_freshness or has_date_after or has_date_before
    )

    for prov in providers:
        caps = caps_map[prov]
        reasons: list[str] = []
        if has_any_date and not caps.dates:
            if has_freshness:
                reasons.append("freshness")
            if has_date_after:
                reasons.append("date_after")
            if has_date_before:
                reasons.append("date_before")
            if not reasons:
                reasons.append("date_filter")
        if request.include_domains:
            if caps.max_domains == 0:
                reasons.append("domain_filter")
            elif len(request.include_domains) > caps.max_domains:
                reasons.append("domain_filter_limit")
            elif not caps.domain_paths and any(not _is_simple_host(d) for d in request.include_domains):
                reasons.append("domain_filter_syntax")
        if reasons:
            unsupported[prov] = reasons
    return unsupported


def validate_rows_strict(
    rows: list[dict],
    request: SearchRequest,
) -> tuple[list[dict], dict[str, int]]:
    """Apply strict v0.5.0 domain and date validation (E4: undated rows dropped when date-filtered)."""
    if not request.has_filters:
        return list(rows), {}
    start = _instant(request.start_published_date)
    end = _instant(request.end_published_date)
    dated = bool(request.start_published_date or request.end_published_date)
    kept: list[dict] = []
    dropped: dict[str, int] = {}

    for item in rows:
        reason: str | None = None
        if request.include_domains:
            match = domain_matches(item.get("url"), request.include_domains)
            if match is None:
                reason = "invalid_url"
            elif not match:
                reason = "domain_mismatch"
        if reason is None and dated:
            window = published_window(item.get("published_at"))
            if window is None:
                reason = "undated"
            elif (start is not None and window[1] < start) or (end is not None and window[0] >= end):
                reason = "outside_date_range"
        if reason is not None:
            dropped[reason] = dropped.get(reason, 0) + 1
        else:
            kept.append(item)
    return kept, dropped


def map_exa_error(error: ExaError) -> SearchProviderError:
    """Map ExaError to provider-neutral SEARCH_PROVIDER_* code (M1 §4.3)."""
    if error.reason == "direct_circuit_open":
        return SearchProviderError("SEARCH_PROVIDER_COOLDOWN", http_status=error.status, reason="provider_circuit_open")
    if error.code == "SEARCH_FILTER_UNVERIFIABLE":
        return SearchProviderError("SEARCH_FILTER_UNVERIFIABLE", reason=error.reason)
    if error.code == "EXA_TIMEOUT":
        return SearchProviderError("SEARCH_PROVIDER_TIMEOUT", http_status=error.status, reason=error.reason)
    if error.code == "EXA_RATE_LIMITED":
        return SearchProviderError("SEARCH_PROVIDER_RATE_LIMITED", http_status=error.status, reason=error.reason)
    if error.code == "EXA_QUOTA_EXHAUSTED":
        return SearchProviderError("SEARCH_PROVIDER_QUOTA_EXHAUSTED", http_status=error.status, reason=error.reason)
    if error.code == "EXA_AUTH_ERROR":
        return SearchProviderError("SEARCH_PROVIDER_AUTH_ERROR", http_status=error.status, reason=error.reason)
    if error.code == "EXA_INVALID_REQUEST":
        return SearchProviderError("SEARCH_PROVIDER_REJECTED", http_status=error.status, reason=error.reason)
    if error.code == "EXA_UNAVAILABLE" and error.reason in ("malformed_response", "response_size_limit"):
        return SearchProviderError("SEARCH_PROVIDER_INVALID_RESPONSE", http_status=error.status, reason=error.reason)
    return SearchProviderError("SEARCH_PROVIDER_UNAVAILABLE", http_status=error.status, reason=error.reason)


def _bound_envelope(envelope: dict) -> dict:
    """Keep the JSON within MAX_ENVELOPE_CHARS: trim texts from the last rank up, then drop rows."""
    encoded = json.dumps(envelope, ensure_ascii=False)
    if len(encoded) <= MAX_ENVELOPE_CHARS:
        return envelope
    results = envelope.get("results") or []
    for item in reversed(results):
        if len(json.dumps(envelope, ensure_ascii=False)) <= MAX_ENVELOPE_CHARS:
            break
        text = item.get("text")
        if isinstance(text, str) and text:
            excess = len(json.dumps(envelope, ensure_ascii=False)) - MAX_ENVELOPE_CHARS
            keep = max(0, len(text) - excess)
            item["text"] = text[:keep]
    omitted = 0
    while results and len(json.dumps(envelope, ensure_ascii=False)) > MAX_ENVELOPE_CHARS:
        results.pop()
        omitted += 1
        envelope["results_omitted"] = omitted
    return envelope


def _error_envelope(
    code: str,
    *,
    reason: str | None = None,
    configuration_error: bool = False,
    attempts: list[dict] | None = None,
    unsupported: dict[str, list[str]] | None = None,
    http_status: int | None = None,
) -> dict:
    err: dict[str, Any] = {
        "code": code,
        "reason": reason,
        "configuration_error": configuration_error,
        "attempts": attempts if attempts is not None else [],
    }
    if http_status is not None:
        err["http_status"] = http_status
    if unsupported is not None:
        err["unsupported"] = unsupported
    return {"error": err}


def _emit_telemetry(
    *,
    mode: str,
    providers: list[str],
    outcome: str,
    elapsed_ms: int,
    received: int = 0,
    returned: int = 0,
    has_date_filter: bool = False,
    has_domain_filter: bool = False,
) -> None:
    """Emit one privacy-safe log line (M1 §10.3): never log query, URLs, domains, keys, or identity."""
    _log.info(
        "search_router mode=%s providers=%s outcome=%s elapsed_ms=%d received=%d returned=%d date_filter=%s domain_filter=%s",
        mode,
        ",".join(providers),
        outcome,
        elapsed_ms,
        received,
        returned,
        "yes" if has_date_filter else "no",
        "yes" if has_domain_filter else "no",
    )


class SearchRouter:
    """Central v0.5.0 search router wrapping ExaRouter and new search adapters."""

    def __init__(
        self,
        config: SearchConfig,
        *,
        exa_config: ExaConfig | None = None,
        exa_router_factory: Callable[[ExaConfig], ExaRouter] | None = None,
        adapters: dict[str, SearchAdapter] | None = None,
        ledger: SearchUsageLedger | None = None,
        breakers: dict[str, ProviderBreaker] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self.exa_config = exa_config
        self._exa_router_factory = exa_router_factory
        self.caps_map = capabilities_for(config)
        self.ledger = ledger or SearchUsageLedger(config.usage_database)
        self._breakers = breakers
        self.clock = clock
        self._adapters: dict[str, SearchAdapter] = dict(adapters) if adapters is not None else {}

    def _get_breaker(self, provider: str) -> ProviderBreaker:
        if self._breakers is not None and provider in self._breakers:
            return self._breakers[provider]
        return shared_breaker(provider)

    def _get_adapter(self, provider: str) -> SearchAdapter:
        if provider in self._adapters:
            return self._adapters[provider]
        caps = self.caps_map[provider]
        if provider == "deepseek":
            adapter: SearchAdapter = DeepSeekSearchAdapter(self.config.deepseek_key, caps=caps)
        elif provider == "tavily_keyless":
            adapter = TavilyKeylessAdapter(caps=caps)
        elif provider == "parallel_keyless":
            adapter = ParallelKeylessAdapter(caps=caps)
        else:
            raise SearchProviderError("SEARCH_INVALID_REQUEST", reason="unknown_provider")
        self._adapters[provider] = adapter
        return adapter

    def _load_exa_config(self) -> ExaConfig:
        if self.exa_config is not None:
            return self.exa_config
        return ExaConfig.from_env()

    async def _run_exa(self, provider: str, request: SearchRequest, deadline: Deadline) -> list[dict]:
        exa_cfg = self._load_exa_config()
        mode = "direct" if provider == "exa_direct" else "remote_mcp"
        scoped_cfg = replace(exa_cfg, mode=mode)
        if self._exa_router_factory is not None:
            router = self._exa_router_factory(scoped_cfg)
        else:
            from server import call_exa
            from exa_provider import RemoteExaMcpProvider

            router = ExaRouter(scoped_cfg, RemoteExaMcpProvider(call_exa, scoped_cfg.key), clock=self.clock)
        # Pass an unfiltered request to ExaRouter only if needed? No: Exa Direct
        # supports filters natively, and ExaRouter.search runs enforce_filters.
        # Strict post-filtering (dropping undated rows) runs right after in SearchRouter.
        try:
            result = await router.search(request, deadline=deadline)
        except ExaError:
            raise
        except Exception:
            raise ExaError("EXA_UNAVAILABLE", reason="malformed_response") from None
        text_kind = "highlights" if provider == "exa_direct" else "excerpt"
        received = result.get("results", [])
        rows: list[dict] = []
        for item in received:
            url = item.get("url")
            # exa_provider cuts URLs at this length; a cut URL names another resource.
            if isinstance(url, str) and len(url) >= MAX_URL_CHARS:
                continue
            row = _normalize_row(url=url, title=item.get("title"), text=item.get("text"),
                                 text_kind=text_kind, published_at=item.get("published_at"))
            if row is not None:
                rows.append(row)
        if received and not rows:
            raise ExaError("EXA_UNAVAILABLE", reason="malformed_response")
        return rows

    async def _call_adapter(self, provider: str, request: SearchRequest, timeout: float) -> list[dict]:
        """Run one adapter; an unexpected failure becomes a classified provider error."""
        try:
            return await asyncio.wait_for(self._get_adapter(provider).search(request, timeout), timeout=timeout)
        except (TimeoutError, SearchProviderError):
            raise
        except Exception:
            raise SearchProviderError(
                "SEARCH_PROVIDER_INVALID_RESPONSE", reason="unprocessable_response"
            ) from None

    def _precheck(
        self,
        providers: list[str],
        request: SearchRequest,
        *,
        identity: str | None,
        filters_echo: dict | None,
    ) -> dict | None:
        if self.config.config_error:
            return _error_envelope(
                "SEARCH_CONFIG_INVALID",
                reason=self.config.config_error_reason,
                configuration_error=True,
            )
        if not self.config.multi_enabled:
            return _error_envelope("SEARCH_PROVIDER_DISABLED", reason="search_multi_disabled")

        if not isinstance(providers, list) or not (1 <= len(providers) <= 3):
            return _error_envelope("SEARCH_INVALID_REQUEST", reason="invalid_providers")
        if any(not isinstance(p, str) or p not in ALL_PROVIDERS for p in providers):
            return _error_envelope("SEARCH_INVALID_REQUEST", reason="unknown_provider")
        if len(set(providers)) != len(providers):
            return _error_envelope("SEARCH_INVALID_REQUEST", reason="duplicate_provider")

        if len(providers) >= 2:
            if not self.config.aggregation_enabled:
                return _error_envelope("SEARCH_AGGREGATION_DISABLED", reason="aggregation_disabled")
            families = [self.caps_map[p].index_family for p in providers]
            if len(set(families)) != len(families):
                return _error_envelope(
                    "SEARCH_PROVIDERS_NOT_INDEPENDENT", reason="duplicate_index_family"
                )

        for prov in providers:
            if prov in NEW_PROVIDERS:
                if not identity or (prov, identity) not in self.config.grants:
                    return _error_envelope(
                        "SEARCH_PROVIDER_NOT_PERMITTED", reason="provider_grant_required"
                    )
                if prov == "deepseek" and not self.config.deepseek_key and prov not in self._adapters:
                    return _error_envelope(
                        "SEARCH_PROVIDER_DISABLED",
                        reason="api_key_missing",
                        configuration_error=True,
                    )
            else:
                try:
                    exa_cfg = self._load_exa_config()
                except ExaError as err:
                    return _error_envelope(
                        "SEARCH_CONFIG_INVALID",
                        reason=err.reason,
                        configuration_error=True,
                    )
                if exa_cfg.mode == "direct" and prov == "exa_remote_mcp":
                    return _error_envelope("SEARCH_PROVIDER_DISABLED", reason="exa_provider_policy")
                if exa_cfg.mode == "remote_mcp" and prov == "exa_direct":
                    return _error_envelope("SEARCH_PROVIDER_DISABLED", reason="exa_provider_policy")
                if prov == "exa_direct" and not exa_cfg.key and self._exa_router_factory is None:
                    return _error_envelope(
                        "SEARCH_PROVIDER_DISABLED",
                        reason="api_key_missing",
                        configuration_error=True,
                    )

        unsupported = check_filter_capabilities(providers, request, self.caps_map, filters_echo)
        if unsupported:
            return _error_envelope(
                "SEARCH_FILTER_UNSUPPORTED",
                reason="provider_capability",
                unsupported=unsupported,
            )

        if "deepseek" in providers and request.has_filters:
            if DEEPSEEK_OPERATOR_CONFLICT_RE.search(request.query):
                return _error_envelope("SEARCH_INVALID_REQUEST", reason="query_operator_conflict")
            if len(build_deepseek_query(request)) > MAX_DEEPSEEK_QUERY_CHARS:
                return _error_envelope("SEARCH_INVALID_REQUEST", reason="query_too_long")

        return None

    async def search_multi(
        self,
        request: SearchRequest,
        providers: list[str],
        *,
        identity: str | None,
        filters_echo: dict | None = None,
        deadline: Deadline | None = None,
    ) -> dict:
        """Execute explicit single-provider search (M2) with strict gates and budget control."""
        started = self.clock()
        has_date = bool(request.start_published_date or request.end_published_date)
        has_domain = bool(request.include_domains)
        mode = "single" if isinstance(providers, list) and len(providers) == 1 else "aggregate"

        precheck_err = self._precheck(providers, request, identity=identity, filters_echo=filters_echo)
        if precheck_err is not None:
            _emit_telemetry(
                mode=mode,
                providers=[str(p) for p in providers] if isinstance(providers, list) else [],
                outcome=precheck_err["error"]["code"],
                elapsed_ms=int((self.clock() - started) * 1000),
                has_date_filter=has_date,
                has_domain_filter=has_domain,
            )
            return precheck_err

        dl = deadline or Deadline(MULTI_TOTAL_SECONDS, clock=self.clock)
        global_sem, provider_sems = _get_semaphores()

        try:
            await asyncio.wait_for(global_sem.acquire(), timeout=min(SLOT_WAIT_SECONDS, max(0.01, dl.remaining())))
        except TimeoutError:
            _emit_telemetry(
                mode=mode,
                providers=list(providers),
                outcome="SEARCH_BUSY",
                elapsed_ms=int((self.clock() - started) * 1000),
                has_date_filter=has_date,
                has_domain_filter=has_domain,
            )
            return _error_envelope("SEARCH_BUSY", reason="concurrency_limit")

        if len(providers) >= 2:
            try:
                return await self._execute_aggregate(
                    providers, request, dl, started, filters_echo, has_date, has_domain, provider_sems
                )
            finally:
                global_sem.release()

        provider = providers[0]
        caps = self.caps_map[provider]
        prov_sem = provider_sems.get(provider)
        prov_acquired = False
        try:
            if prov_sem is not None:
                try:
                    await asyncio.wait_for(
                        prov_sem.acquire(),
                        timeout=min(SLOT_WAIT_SECONDS, max(0.01, dl.remaining())),
                    )
                    prov_acquired = True
                except TimeoutError:
                    _emit_telemetry(
                        mode=mode,
                        providers=[provider],
                        outcome="SEARCH_BUSY",
                        elapsed_ms=int((self.clock() - started) * 1000),
                        has_date_filter=has_date,
                        has_domain_filter=has_domain,
                    )
                    return _error_envelope("SEARCH_BUSY", reason="provider_concurrency_limit")

            if provider in EXA_PROVIDERS:
                return await self._execute_exa_single(
                    provider, request, dl, started, filters_echo, has_date, has_domain
                )
            return await self._execute_new_single(
                provider, caps, request, dl, started, filters_echo, has_date, has_domain
            )
        finally:
            if prov_acquired and prov_sem is not None:
                prov_sem.release()
            global_sem.release()

    async def _execute_aggregate(
        self,
        providers: list[str],
        request: SearchRequest,
        dl: Deadline,
        started: float,
        filters_echo: dict | None,
        has_date: bool,
        has_domain: bool,
        provider_sems: dict[str, asyncio.Semaphore],
    ) -> dict:
        """Execute 2-3 independent providers in parallel and merge with deterministic RRF (M3)."""
        attempts_by_provider: dict[str, dict[str, Any]] = {}
        acquired_sems: dict[str, asyncio.Semaphore] = {}
        probes: dict[str, tuple[ProviderBreaker, int | None]] = {}
        reserved_cost: dict[str, int] = {}
        runnable: list[str] = []

        def _release_provider_resources(prov: str) -> None:
            if prov in probes:
                brk, prb = probes.pop(prov)
                brk.release(prb)
            if prov in acquired_sems:
                acquired_sems.pop(prov).release()

        try:
            # Step 1: Per-provider slot, breaker check, and pre-ledger deadline check.
            for prov in providers:
                caps = self.caps_map[prov]
                sem = provider_sems.get(prov)
                if sem is not None:
                    try:
                        await asyncio.wait_for(
                            sem.acquire(),
                            timeout=min(SLOT_WAIT_SECONDS, max(0.01, dl.remaining())),
                        )
                        acquired_sems[prov] = sem
                    except TimeoutError:
                        attempts_by_provider[prov] = {
                            "provider": prov,
                            "outcome": "skipped",
                            "code": "SEARCH_BUSY",
                            "reason": "provider_concurrency_limit",
                            "elapsed_ms": 0,
                        }
                        continue

                if prov in NEW_PROVIDERS:
                    brk = self._get_breaker(prov)
                    try:
                        prb = brk.check()
                        probes[prov] = (brk, prb)
                    except SearchProviderError as err:
                        attempts_by_provider[prov] = {
                            "provider": prov,
                            "outcome": "skipped",
                            "code": err.code,
                            "reason": err.reason,
                            "elapsed_ms": 0,
                        }
                        _release_provider_resources(prov)
                        continue

                if dl.budget(caps.timeout) is None:
                    attempts_by_provider[prov] = {
                        "provider": prov,
                        "outcome": "skipped",
                        "code": "SEARCH_PROVIDER_TIMEOUT",
                        "reason": "skipped_deadline",
                        "elapsed_ms": 0,
                    }
                    _release_provider_resources(prov)
                    continue

                runnable.append(prov)

            # Step 2: Combined atomic SQLite ledger reservation for all runnable new providers.
            new_reqs = [
                ReservationRequest(
                    provider=prov,
                    minute_limit=self.caps_map[prov].limits[0],
                    daily_limit=self.caps_map[prov].limits[1],
                    monthly_limit=self.caps_map[prov].limits[2],
                    cost_microusd=self.caps_map[prov].paid_microusd,
                )
                for prov in runnable
                if prov in NEW_PROVIDERS
            ]
            if new_reqs:
                decisions = await self.ledger.reserve(
                    new_reqs,
                    paid_monthly_limit_microusd=self.config.paid_monthly_limit_microusd,
                    timeout=_ledger_timeout(dl),
                )
                still_runnable: list[str] = []
                for prov in runnable:
                    if prov in NEW_PROVIDERS:
                        dec = decisions[prov]
                        if not dec.allowed:
                            attempts_by_provider[prov] = {
                                "provider": prov,
                                "outcome": "skipped",
                                "code": dec.code or "SEARCH_BUDGET_UNAVAILABLE",
                                "reason": dec.reason,
                                "elapsed_ms": int((self.clock() - started) * 1000),
                            }
                            _release_provider_resources(prov)
                            continue
                        reserved_cost[prov] = dec.cost_microusd
                    still_runnable.append(prov)
                runnable = still_runnable

            # Step 3: Post-ledger deadline re-check (reservations stay counted if skipped).
            dispatch_list: list[tuple[str, float]] = []
            for prov in runnable:
                timeout = dl.budget(self.caps_map[prov].timeout)
                if timeout is None:
                    att: dict[str, Any] = {
                        "provider": prov,
                        "outcome": "skipped",
                        "code": "SEARCH_PROVIDER_TIMEOUT",
                        "reason": "skipped_deadline",
                        "elapsed_ms": int((self.clock() - started) * 1000),
                    }
                    if reserved_cost.get(prov):
                        att["reserved_cost_usd"] = reserved_cost[prov] / 1_000_000
                    attempts_by_provider[prov] = att
                    _release_provider_resources(prov)
                    continue
                dispatch_list.append((prov, timeout))

            # Step 4: Parallel dispatch of all runnable providers; wait for all to complete.
            succeeded_rows: dict[str, list[dict]] = {}
            total_received = 0

            async def _run_one(prov: str, timeout: float) -> None:
                nonlocal total_received
                attempt_start = self.clock()
                cost_micro = reserved_cost.get(prov, 0)
                try:
                    if prov in EXA_PROVIDERS:
                        try:
                            rows = await self._run_exa(prov, request, dl)
                        except ExaError as err:
                            mapped = map_exa_error(err)
                            att: dict[str, Any] = {
                                "provider": prov,
                                "outcome": "error",
                                "code": mapped.code,
                                "elapsed_ms": int((self.clock() - attempt_start) * 1000),
                            }
                            if mapped.http_status is not None:
                                att["http_status"] = mapped.http_status
                            if mapped.reason is not None:
                                att["reason"] = mapped.reason
                            attempts_by_provider[prov] = att
                            return
                    else:
                        brk, prb = probes.get(prov, (self._get_breaker(prov), None))
                        try:
                            rows = await self._call_adapter(prov, request, timeout)
                        except TimeoutError:
                            err = SearchProviderError(
                                "SEARCH_PROVIDER_TIMEOUT",
                                reason="deadline_exceeded" if timeout < self.caps_map[prov].timeout else None,
                            )
                            brk.record(err)
                            att = {
                                "provider": prov,
                                "outcome": "error",
                                "code": err.code,
                                "elapsed_ms": int((self.clock() - attempt_start) * 1000),
                            }
                            if err.reason:
                                att["reason"] = err.reason
                            if cost_micro:
                                att["reserved_cost_usd"] = cost_micro / 1_000_000
                            attempts_by_provider[prov] = att
                            return
                        except SearchProviderError as err:
                            brk.record(err)
                            att = {
                                "provider": prov,
                                "outcome": "error",
                                "code": err.code,
                                "elapsed_ms": int((self.clock() - attempt_start) * 1000),
                            }
                            if err.http_status is not None:
                                att["http_status"] = err.http_status
                            if err.reason is not None:
                                att["reason"] = err.reason
                            if cost_micro:
                                att["reserved_cost_usd"] = cost_micro / 1_000_000
                            attempts_by_provider[prov] = att
                            return
                        else:
                            brk.succeed(prb)

                    received = len(rows)
                    total_received += received
                    kept, dropped = validate_rows_strict(rows, request)
                    elapsed_ms = int((self.clock() - attempt_start) * 1000)

                    if received > 0 and not kept:
                        att = {
                            "provider": prov,
                            "outcome": "filtered_out",
                            "code": "SEARCH_FILTER_UNVERIFIABLE",
                            "received": received,
                            "returned": 0,
                            "dropped": dropped,
                            "elapsed_ms": elapsed_ms,
                        }
                        if cost_micro:
                            att["reserved_cost_usd"] = cost_micro / 1_000_000
                        attempts_by_provider[prov] = att
                        return

                    succeeded_rows[prov] = kept
                    att = {
                        "provider": prov,
                        "outcome": "ok",
                        "received": received,
                        "returned": len(kept),
                        "elapsed_ms": elapsed_ms,
                    }
                    if dropped:
                        att["dropped"] = dropped
                    if cost_micro:
                        att["reserved_cost_usd"] = cost_micro / 1_000_000
                    attempts_by_provider[prov] = att
                finally:
                    _release_provider_resources(prov)

            tasks = [asyncio.create_task(_run_one(prov, timeout)) for prov, timeout in dispatch_list]
            if tasks:
                try:
                    await asyncio.wait(tasks)
                except asyncio.CancelledError:
                    for t in tasks:
                        t.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                    raise
                for task, (prov, _) in zip(tasks, dispatch_list):
                    failed = task.cancelled() or task.exception() is not None
                    if failed and prov not in attempts_by_provider:
                        # Last resort: never lose a provider or its reserved cost.
                        att = {
                            "provider": prov,
                            "outcome": "error",
                            "code": "SEARCH_PROVIDER_INVALID_RESPONSE",
                            "reason": "unprocessable_response",
                        }
                        if reserved_cost.get(prov):
                            att["reserved_cost_usd"] = reserved_cost[prov] / 1_000_000
                        attempts_by_provider[prov] = att
        finally:
            for prov in list(probes.keys()):
                _release_provider_resources(prov)
            for prov in list(acquired_sems.keys()):
                _release_provider_resources(prov)

        attempts = [attempts_by_provider[p] for p in providers if p in attempts_by_provider]
        if not succeeded_rows:
            _emit_telemetry(
                mode="aggregate",
                providers=list(providers),
                outcome="SEARCH_ALL_PROVIDERS_FAILED",
                elapsed_ms=int((self.clock() - started) * 1000),
                received=total_received,
                returned=0,
                has_date_filter=has_date,
                has_domain_filter=has_domain,
            )
            return _error_envelope(
                "SEARCH_ALL_PROVIDERS_FAILED",
                reason="all_providers_failed",
                attempts=attempts,
            )

        merged = merge_and_rank(succeeded_rows, request.num_results)
        partial = len(succeeded_rows) < len(providers)
        envelope = _bound_envelope({
            "mode": "aggregate",
            "providers": list(providers),
            "partial": partial,
            "untrusted": True,
            "results": merged,
            "attempts": attempts,
            "filters": filters_echo,
        })
        _emit_telemetry(
            mode="aggregate",
            providers=list(providers),
            outcome="partial" if partial else "ok",
            elapsed_ms=int((self.clock() - started) * 1000),
            received=total_received,
            returned=len(merged),
            has_date_filter=has_date,
            has_domain_filter=has_domain,
        )
        return envelope

    async def _execute_exa_single(
        self,
        provider: str,
        request: SearchRequest,
        dl: Deadline,
        started: float,
        filters_echo: dict | None,
        has_date: bool,
        has_domain: bool,
    ) -> dict:
        attempt_start = self.clock()
        try:
            rows = await self._run_exa(provider, request, dl)
        except ExaError as err:
            mapped = map_exa_error(err)
            elapsed_ms = int((self.clock() - attempt_start) * 1000)
            attempt: dict[str, Any] = {
                "provider": provider,
                "outcome": "error",
                "code": mapped.code,
                "elapsed_ms": elapsed_ms,
            }
            if mapped.http_status is not None:
                attempt["http_status"] = mapped.http_status
            if mapped.reason is not None:
                attempt["reason"] = mapped.reason
            _emit_telemetry(
                mode="single",
                providers=[provider],
                outcome=mapped.code,
                elapsed_ms=int((self.clock() - started) * 1000),
                has_date_filter=has_date,
                has_domain_filter=has_domain,
            )
            return _error_envelope(
                mapped.code,
                reason=mapped.reason,
                http_status=mapped.http_status,
                configuration_error=mapped.code == "SEARCH_PROVIDER_AUTH_ERROR",
                attempts=[attempt],
            )

        return self._finalize_single_success(
            provider=provider,
            rows=rows,
            request=request,
            started=started,
            attempt_start=attempt_start,
            filters_echo=filters_echo,
            has_date=has_date,
            has_domain=has_domain,
            reserved_cost_microusd=0,
        )

    async def _execute_new_single(
        self,
        provider: str,
        caps: Capabilities,
        request: SearchRequest,
        dl: Deadline,
        started: float,
        filters_echo: dict | None,
        has_date: bool,
        has_domain: bool,
    ) -> dict:
        breaker = self._get_breaker(provider)
        attempt_start = self.clock()
        probe: int | None = None
        try:
            try:
                probe = breaker.check()
            except SearchProviderError as err:
                attempt = {
                    "provider": provider,
                    "outcome": "skipped",
                    "code": err.code,
                    "reason": err.reason,
                    "elapsed_ms": 0,
                }
                _emit_telemetry(
                    mode="single",
                    providers=[provider],
                    outcome=err.code,
                    elapsed_ms=int((self.clock() - started) * 1000),
                    has_date_filter=has_date,
                    has_domain_filter=has_domain,
                )
                return _error_envelope(err.code, reason=err.reason, attempts=[attempt])

            if dl.budget(caps.timeout) is None:
                attempt = {
                    "provider": provider,
                    "outcome": "skipped",
                    "code": "SEARCH_PROVIDER_TIMEOUT",
                    "reason": "skipped_deadline",
                    "elapsed_ms": 0,
                }
                _emit_telemetry(
                    mode="single",
                    providers=[provider],
                    outcome="SEARCH_PROVIDER_TIMEOUT",
                    elapsed_ms=int((self.clock() - started) * 1000),
                    has_date_filter=has_date,
                    has_domain_filter=has_domain,
                )
                return _error_envelope(
                    "SEARCH_PROVIDER_TIMEOUT", reason="skipped_deadline", attempts=[attempt]
                )

            decisions = await self.ledger.reserve(
                [
                    ReservationRequest(
                        provider=provider,
                        minute_limit=caps.limits[0],
                        daily_limit=caps.limits[1],
                        monthly_limit=caps.limits[2],
                        cost_microusd=caps.paid_microusd,
                    )
                ],
                paid_monthly_limit_microusd=self.config.paid_monthly_limit_microusd,
                timeout=_ledger_timeout(dl),
            )
            decision = decisions[provider]
            if not decision.allowed:
                code = decision.code or "SEARCH_BUDGET_UNAVAILABLE"
                attempt = {
                    "provider": provider,
                    "outcome": "skipped",
                    "code": code,
                    "reason": decision.reason,
                    "elapsed_ms": int((self.clock() - attempt_start) * 1000),
                }
                _emit_telemetry(
                    mode="single",
                    providers=[provider],
                    outcome=code,
                    elapsed_ms=int((self.clock() - started) * 1000),
                    has_date_filter=has_date,
                    has_domain_filter=has_domain,
                )
                return _error_envelope(code, reason=decision.reason, attempts=[attempt])

            # Re-check remaining deadline after ledger persistence (M1 §4.4).
            timeout = dl.budget(caps.timeout)
            if timeout is None:
                attempt = {
                    "provider": provider,
                    "outcome": "skipped",
                    "code": "SEARCH_PROVIDER_TIMEOUT",
                    "reason": "skipped_deadline",
                    "elapsed_ms": int((self.clock() - attempt_start) * 1000),
                }
                if decision.cost_microusd:
                    attempt["reserved_cost_usd"] = decision.cost_microusd / 1_000_000
                _emit_telemetry(
                    mode="single",
                    providers=[provider],
                    outcome="SEARCH_PROVIDER_TIMEOUT",
                    elapsed_ms=int((self.clock() - started) * 1000),
                    has_date_filter=has_date,
                    has_domain_filter=has_domain,
                )
                return _error_envelope(
                    "SEARCH_PROVIDER_TIMEOUT", reason="skipped_deadline", attempts=[attempt]
                )

            try:
                rows = await self._call_adapter(provider, request, timeout)
            except TimeoutError:
                err = SearchProviderError(
                    "SEARCH_PROVIDER_TIMEOUT",
                    reason="deadline_exceeded" if timeout < caps.timeout else None,
                )
                breaker.record(err)
                attempt = {
                    "provider": provider,
                    "outcome": "error",
                    "code": err.code,
                    "elapsed_ms": int((self.clock() - attempt_start) * 1000),
                }
                if err.reason:
                    attempt["reason"] = err.reason
                if decision.cost_microusd:
                    attempt["reserved_cost_usd"] = decision.cost_microusd / 1_000_000
                _emit_telemetry(
                    mode="single",
                    providers=[provider],
                    outcome=err.code,
                    elapsed_ms=int((self.clock() - started) * 1000),
                    has_date_filter=has_date,
                    has_domain_filter=has_domain,
                )
                return _error_envelope(err.code, reason=err.reason, attempts=[attempt])
            except SearchProviderError as err:
                breaker.record(err)
                attempt = {
                    "provider": provider,
                    "outcome": "error",
                    "code": err.code,
                    "elapsed_ms": int((self.clock() - attempt_start) * 1000),
                }
                if err.http_status is not None:
                    attempt["http_status"] = err.http_status
                if err.reason is not None:
                    attempt["reason"] = err.reason
                if decision.cost_microusd:
                    attempt["reserved_cost_usd"] = decision.cost_microusd / 1_000_000
                _emit_telemetry(
                    mode="single",
                    providers=[provider],
                    outcome=err.code,
                    elapsed_ms=int((self.clock() - started) * 1000),
                    has_date_filter=has_date,
                    has_domain_filter=has_domain,
                )
                return _error_envelope(
                    err.code,
                    reason=err.reason,
                    http_status=err.http_status,
                    configuration_error=err.code == "SEARCH_PROVIDER_AUTH_ERROR",
                    attempts=[attempt],
                )
            else:
                breaker.succeed(probe)
                return self._finalize_single_success(
                    provider=provider,
                    rows=rows,
                    request=request,
                    started=started,
                    attempt_start=attempt_start,
                    filters_echo=filters_echo,
                    has_date=has_date,
                    has_domain=has_domain,
                    reserved_cost_microusd=decision.cost_microusd,
                )
        finally:
            breaker.release(probe)

    def _finalize_single_success(
        self,
        *,
        provider: str,
        rows: list[dict],
        request: SearchRequest,
        started: float,
        attempt_start: float,
        filters_echo: dict | None,
        has_date: bool,
        has_domain: bool,
        reserved_cost_microusd: int,
    ) -> dict:
        received = len(rows)
        kept, dropped = validate_rows_strict(rows, request)
        kept = kept[: request.num_results]
        elapsed_ms = int((self.clock() - attempt_start) * 1000)

        if received > 0 and not kept:
            attempt: dict[str, Any] = {
                "provider": provider,
                "outcome": "filtered_out",
                "code": "SEARCH_FILTER_UNVERIFIABLE",
                "received": received,
                "returned": 0,
                "dropped": dropped,
                "elapsed_ms": elapsed_ms,
            }
            if reserved_cost_microusd:
                attempt["reserved_cost_usd"] = reserved_cost_microusd / 1_000_000
            _emit_telemetry(
                mode="single",
                providers=[provider],
                outcome="SEARCH_FILTER_UNVERIFIABLE",
                elapsed_ms=int((self.clock() - started) * 1000),
                received=received,
                returned=0,
                has_date_filter=has_date,
                has_domain_filter=has_domain,
            )
            return _error_envelope(
                "SEARCH_FILTER_UNVERIFIABLE",
                reason="all_results_failed_filter_validation",
                attempts=[attempt],
            )

        results_out: list[dict] = []
        for idx, item in enumerate(kept, start=1):
            results_out.append({
                "url": item["url"],
                "title": item.get("title"),
                "text": item.get("text", ""),
                "text_kind": item.get("text_kind", "excerpt"),
                "published_at": item.get("published_at"),
                "sources": [
                    {
                        "provider": provider,
                        "rank": idx,
                        "url": item["url"],
                        "published_at": item.get("published_at"),
                    }
                ],
            })

        attempt_ok: dict[str, Any] = {
            "provider": provider,
            "outcome": "ok",
            "received": received,
            "returned": len(results_out),
            "elapsed_ms": elapsed_ms,
        }
        if dropped:
            attempt_ok["dropped"] = dropped
        if reserved_cost_microusd:
            attempt_ok["reserved_cost_usd"] = reserved_cost_microusd / 1_000_000

        envelope = _bound_envelope({
            "mode": "single",
            "providers": [provider],
            "partial": False,
            "untrusted": True,
            "results": results_out,
            "attempts": [attempt_ok],
            "filters": filters_echo,
        })
        _emit_telemetry(
            mode="single",
            providers=[provider],
            outcome="ok",
            elapsed_ms=int((self.clock() - started) * 1000),
            received=received,
            returned=len(results_out),
            has_date_filter=has_date,
            has_domain_filter=has_domain,
        )
        return envelope

    async def maybe_auto_fallback(
        self,
        exa_error: ExaError,
        request: SearchRequest,
        *,
        identity: str | None,
        deadline: Deadline,
        filters_echo: dict | None = None,
    ) -> dict | None:
        """Optional E5 auto-fallback after a completely failed Exa chain.

        Returns an Exa-compatible result envelope on success, or None to keep the
        original ExaError (appending any fallback attempt without duplication).
        """
        if not self.config.config_error and not self.config.auto_fallbacks:
            return None

        if self.config.config_error:
            if os.getenv("SEARCH_AUTO_FALLBACKS", "").strip():
                _append_unique_attempt(
                    exa_error.attempts,
                    {
                        "provider": "auto_fallback",
                        "outcome": "error",
                        "code": "SEARCH_CONFIG_INVALID",
                        "reason": self.config.config_error_reason,
                    },
                )
            return None

        if exa_error.code not in AUTO_FALLBACK_ELIGIBLE_EXA_CODES:
            return None

        provider = self.config.auto_fallbacks[0]
        if provider not in KEYLESS_PROVIDERS:
            return None

        # Only OAuth identities with explicit grant may reach new providers.
        if not identity or (provider, identity) not in self.config.grants:
            return None

        unsupported = check_filter_capabilities([provider], request, self.caps_map, filters_echo)
        if unsupported:
            return None

        caps = self.caps_map[provider]
        breaker = self._get_breaker(provider)
        started = self.clock()
        slot = _get_semaphores()[1][provider]
        try:
            await asyncio.wait_for(
                slot.acquire(), timeout=min(SLOT_WAIT_SECONDS, max(0.01, deadline.remaining()))
            )
        except TimeoutError:
            _append_unique_attempt(
                exa_error.attempts,
                {
                    "provider": provider,
                    "outcome": "skipped",
                    "code": "SEARCH_BUSY",
                    "reason": "provider_concurrency_limit",
                },
            )
            return None
        probe: int | None = None
        try:
            try:
                probe = breaker.check()
            except SearchProviderError as err:
                _append_unique_attempt(
                    exa_error.attempts,
                    {"provider": provider, "outcome": "skipped", "code": err.code, "reason": err.reason},
                )
                return None

            if deadline.budget(caps.timeout) is None:
                _append_unique_attempt(
                    exa_error.attempts,
                    {
                        "provider": provider,
                        "outcome": "skipped",
                        "code": "SEARCH_PROVIDER_TIMEOUT",
                        "reason": "skipped_deadline",
                    },
                )
                return None

            decisions = await self.ledger.reserve(
                [
                    ReservationRequest(
                        provider=provider,
                        minute_limit=caps.limits[0],
                        daily_limit=caps.limits[1],
                        monthly_limit=caps.limits[2],
                        cost_microusd=0,
                    )
                ],
                paid_monthly_limit_microusd=self.config.paid_monthly_limit_microusd,
                timeout=_ledger_timeout(deadline),
            )
            decision = decisions[provider]
            if not decision.allowed:
                _append_unique_attempt(
                    exa_error.attempts,
                    {
                        "provider": provider,
                        "outcome": "skipped",
                        "code": decision.code or "SEARCH_BUDGET_UNAVAILABLE",
                        "reason": decision.reason,
                    },
                )
                return None

            timeout = deadline.budget(caps.timeout)
            if timeout is None:
                _append_unique_attempt(
                    exa_error.attempts,
                    {
                        "provider": provider,
                        "outcome": "skipped",
                        "code": "SEARCH_PROVIDER_TIMEOUT",
                        "reason": "skipped_deadline",
                    },
                )
                return None

            try:
                rows = await self._call_adapter(provider, request, timeout)
            except TimeoutError:
                err = SearchProviderError("SEARCH_PROVIDER_TIMEOUT")
                breaker.record(err)
                _append_unique_attempt(
                    exa_error.attempts,
                    {
                        "provider": provider,
                        "outcome": "error",
                        "code": err.code,
                        "elapsed_ms": int((self.clock() - started) * 1000),
                    },
                )
                return None
            except SearchProviderError as err:
                breaker.record(err)
                entry: dict[str, Any] = {
                    "provider": provider,
                    "outcome": "error",
                    "code": err.code,
                    "elapsed_ms": int((self.clock() - started) * 1000),
                }
                if err.http_status is not None:
                    entry["http_status"] = err.http_status
                if err.reason is not None:
                    entry["reason"] = err.reason
                _append_unique_attempt(exa_error.attempts, entry)
                return None
            else:
                breaker.succeed(probe)
                kept, dropped = validate_rows_strict(rows, request)
                kept = kept[: request.num_results]
                if len(rows) > 0 and not kept:
                    _append_unique_attempt(
                        exa_error.attempts,
                        {
                            "provider": provider,
                            "outcome": "filtered_out",
                            "code": "SEARCH_FILTER_UNVERIFIABLE",
                            "received": len(rows),
                            "dropped": dropped,
                        },
                    )
                    return None
                now_iso = datetime.now(timezone.utc).isoformat()
                exa_results = [
                    {
                        "provider": provider,
                        "url": item["url"],
                        "requested_url": None,
                        "title": item.get("title"),
                        "text": item.get("text", ""),
                        "author": None,
                        "published_at": item.get("published_at"),
                        "fetched_at": now_iso,
                        "complete": None,
                        "completeness": "unknown",
                        "truncated": len(item.get("text", "")) >= MAX_TEXT_CHARS,
                        "usage": None,
                    }
                    for item in kept
                ]
                _emit_telemetry(
                    mode="auto_fallback",
                    providers=[provider],
                    outcome="ok",
                    elapsed_ms=int((self.clock() - started) * 1000),
                    received=len(rows),
                    returned=len(exa_results),
                    has_date_filter=bool(request.start_published_date or request.end_published_date),
                    has_domain_filter=bool(request.include_domains),
                )
                fallbacks = list(exa_error.attempts) if exa_error.attempts else [exa_error.as_dict()]
                return {
                    "provider": provider,
                    "results": exa_results,
                    "fetched_at": now_iso,
                    "usage": None,
                    "request_id": None,
                    "raw_text": None,
                    "fallbacks": fallbacks,
                }
        finally:
            breaker.release(probe)
            slot.release()


def _ledger_timeout(deadline: Deadline) -> float:
    """Longest useful wait for a reservation; the later deadline check still decides."""
    return max(0.01, deadline.remaining() - DEADLINE_RESERVE_SECONDS)


def _append_unique_attempt(attempts: list[dict], entry: dict) -> None:
    if entry not in attempts:
        attempts.append(entry)
