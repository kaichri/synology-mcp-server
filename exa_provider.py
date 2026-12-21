"""Bounded Exa adapters. No browser, implicit deep search, or raw upstream errors.

Verified against Exa OpenAPI and live MCP list_tools on 2026-10-02.
The HTTPReader/SearchProvider protocols are extension points, not installed services.
"""
import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import itertools
import json
import os
import re
import threading
import time
from typing import Awaitable, Callable, Protocol
from urllib.parse import unquote, urlsplit
import weakref

import httpx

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

MAX_RESULTS = 20
MAX_FETCH = 5
MAX_TEXT = 20000
MAX_TOTAL_TEXT = 50000
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
REQUEST_SECONDS = 25
DEEP_SECONDS = 65
PIPELINE_SECONDS = 90
# One monotonic total budget per web_search call (H2). Each attempt receives
# min(provider limit, remaining - reserve) and is skipped when less than
# min(provider limit, MIN_ATTEMPT_SECONDS) would remain. No retries are added.
SEARCH_TOTAL_SECONDS = 50
DEADLINE_RESERVE_SECONDS = 2
MIN_ATTEMPT_SECONDS = 5
DEADLINE_REASONS = {"skipped_deadline", "deadline_exceeded"}
# A half-open probe is always released in a finally block; the lease only bounds a lost release.
PROBE_LEASE_SECONDS = DEEP_SECONDS + 5
OBJECTIVE = (
    "Find evidence to answer the user's query. Rank original sources, official documentation "
    "and directly relevant reporting first; exclude duplicate pages and promotional noise. "
    "Extract the facts, dates and supporting source URLs needed to assess the answer."
)
QUOTA_TAGS = {"NO_MORE_CREDITS", "API_KEY_BUDGET_EXCEEDED", "TEAM_BUDGET_EXCEEDED"}
INVALID_TAGS = {"INVALID_REQUEST_BODY", "INVALID_REQUEST", "INVALID_NUM_RESULTS", "NUM_RESULTS_EXCEEDED",
                "INVALID_JSON_SCHEMA", "SUBPAGES_LIMIT_EXCEEDED", "PROHIBITED_CONTENT", "CONTENT_FILTER_ERROR"}
POLICY_TAGS = {"PROHIBITED_CONTENT", "CONTENT_FILTER_ERROR"}
RETRYABLE = {"EXA_AUTH_ERROR", "EXA_QUOTA_EXHAUSTED", "EXA_RATE_LIMITED", "EXA_TIMEOUT", "EXA_UNAVAILABLE"}


class ExaError(Exception):
    """Only fixed, non-secret classification is retained; no response bodies or requests."""
    def __init__(self, code: str, *, status: int | None = None, reason: str | None = None):
        self.code = code
        self.status = status
        self.reason = reason
        self.attempts = []
        super().__init__(code)

    def as_dict(self):
        value = {"code": self.code, "http_status": self.status,
                 "reason": self.reason,
                 "configuration_error": self.code == "EXA_AUTH_ERROR"
                 or str(self.reason or "").endswith("_configuration")}
        if self.attempts:
            value["attempts"] = self.attempts
        return value


def classify(status: int, body: object) -> ExaError:
    """Exa documents: branch on the HTTP status first, tags are additional detail.

    Exceptions: a budget/credit tag always means quota (historically also seen
    with 403/429, regression-tested), and policy tags refine 403. Other tags only
    classify bodies without an error status (HTTP 200 with an error tag, or tags
    found in MCP error text).
    """
    tag = body.get("tag") if isinstance(body, dict) else None
    if not isinstance(tag, str):
        tag = None
    if status == 402 or tag in QUOTA_TAGS:
        code = "EXA_QUOTA_EXHAUSTED"
    elif status == 401:
        code = "EXA_AUTH_ERROR"
    elif status == 403:
        code = "EXA_INVALID_REQUEST" if tag in POLICY_TAGS else "EXA_AUTH_ERROR"
    elif status == 429:
        code = "EXA_RATE_LIMITED"
    elif status in (408, 504):
        code = "EXA_TIMEOUT"
    elif status in (400, 404, 409, 422):
        code = "EXA_INVALID_REQUEST"
    elif 500 <= status <= 599:
        code = "EXA_UNAVAILABLE"
    elif tag in INVALID_TAGS:
        code = "EXA_INVALID_REQUEST"
    elif tag == "INVALID_API_KEY":
        code = "EXA_AUTH_ERROR"
    elif tag == "RATE_LIMIT_EXCEEDED":
        code = "EXA_RATE_LIMITED"
    elif tag == "SERVICE_OVERLOADED":
        code = "EXA_UNAVAILABLE"
    else:
        code = "EXA_UNKNOWN_ERROR"
    # Never retain an arbitrary upstream tag/error string (it may echo credentials).
    return ExaError(code, status=status,
                    reason="policy_blocked" if code == "EXA_INVALID_REQUEST" and tag in POLICY_TAGS else None)


def exception_error(error: Exception) -> ExaError:
    if isinstance(error, ExaError):
        return error
    if isinstance(error, BaseExceptionGroup):
        errors = [exception_error(e) for e in error.exceptions if isinstance(e, Exception)]
        return next((e for e in errors if e.code != "EXA_UNKNOWN_ERROR"), ExaError("EXA_UNKNOWN_ERROR"))
    if isinstance(error, (TimeoutError, httpx.TimeoutException)):
        return ExaError("EXA_TIMEOUT")
    if isinstance(error, httpx.HTTPStatusError):
        try:
            body = error.response.json()
        except (ValueError, UnicodeError):
            body = None
        return classify(error.response.status_code, body)
    if isinstance(error, (httpx.NetworkError, httpx.RemoteProtocolError, OSError)):
        return ExaError("EXA_UNAVAILABLE", reason="network_error")
    # MCP wraps tool failures as text. Inspect only known codes, never return that text.
    message = str(error).upper()
    for tag in sorted(QUOTA_TAGS | INVALID_TAGS | {"INVALID_API_KEY", "RATE_LIMIT_EXCEEDED", "SERVICE_OVERLOADED"}):
        if re.search(r"\b" + tag + r"\b", message):
            return classify(0, {"tag": tag})
    status = re.search(r"\bHTTP(?: STATUS)?[: =]*(\d{3})\b", message)
    if status:
        return classify(int(status.group(1)), None)
    return ExaError("EXA_UNKNOWN_ERROR")


def redact(value, secret):
    if isinstance(value, str):
        return value.replace(secret, "[REDACTED]") if secret else value
    if isinstance(value, list):
        return [redact(v, secret) for v in value]
    if isinstance(value, dict):
        return {redact(k, secret): redact(v, secret) for k, v in value.items()}
    return value


@dataclass(frozen=True)
class Config:
    key: str = field(default="", repr=False)
    mode: str = "auto"
    quota_cooldown: int = 3600
    rate_cooldown: int = 60

    @classmethod
    def from_env(cls):
        mode = os.getenv("EXA_PROVIDER", "auto").strip().lower()
        if mode not in {"auto", "direct", "remote_mcp"}:
            raise ExaError("EXA_INVALID_REQUEST", reason="invalid_provider_configuration")
        def seconds(name, default):
            try:
                n = int(os.getenv(name, str(default)))
                if not 1 <= n <= 2592000:
                    raise ValueError()
                return n
            except ValueError:
                raise ExaError("EXA_INVALID_REQUEST", reason="invalid_cooldown_configuration") from None
        key = os.getenv("EXA_API_KEY", "").strip()
        if any(ord(c) < 32 or ord(c) > 126 for c in key):
            raise ExaError("EXA_AUTH_ERROR", reason="invalid_key_configuration")
        return cls(key, mode, seconds("EXA_QUOTA_COOLDOWN_SECONDS", 3600),
                   seconds("EXA_RATE_LIMIT_COOLDOWN_SECONDS", 60))


@dataclass(frozen=True)
class SearchRequest:
    query: str
    num_results: int = 5
    objective: str = OBJECTIVE
    start_published_date: str | None = None
    end_published_date: str | None = None
    include_domains: tuple[str, ...] = ()

    def __post_init__(self):
        if not isinstance(self.query, str) or not self.query.strip() or len(self.query) > 4096:
            raise ExaError("EXA_INVALID_REQUEST", reason="invalid_query")
        if not self.objective.strip() or len(self.objective) > 4096:
            raise ExaError("EXA_INVALID_REQUEST", reason="invalid_objective")
        object.__setattr__(self, "num_results", max(1, min(self.num_results, MAX_RESULTS)))
        for name in ("start_published_date", "end_published_date"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or not value.strip() or len(value) > 64):
                raise ExaError("EXA_INVALID_REQUEST", reason="invalid_date_filter")
        if self.include_domains:
            if (not isinstance(self.include_domains, (list, tuple))
                    or not 1 <= len(self.include_domains) <= 20
                    or any(not isinstance(domain, str) or not domain.strip() or len(domain) > 512
                           for domain in self.include_domains)):
                raise ExaError("EXA_INVALID_REQUEST", reason="invalid_domain_filter")

    @property
    def has_filters(self) -> bool:
        return bool(self.start_published_date or self.end_published_date or self.include_domains)


def checked_urls(urls):
    if not isinstance(urls, list) or not 1 <= len(urls) <= 100:
        raise ExaError("EXA_INVALID_REQUEST", reason="invalid_url_count")
    for url in urls:
        try:
            p = urlsplit(url)
            host = (p.hostname or "").lower()
            if (not isinstance(url, str) or len(url) > 2048 or p.scheme not in {"http", "https"}
                    or p.username is not None or p.password is not None or not host
                    or p.port not in (None, 80 if p.scheme == "http" else 443)
                    or host == "localhost" or host.endswith((".localhost", ".local"))):
                raise ValueError()
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                if "." not in host:
                    raise ValueError()
            else:
                if not ip.is_global or ip.is_multicast or ip.is_reserved:
                    raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise ExaError("EXA_INVALID_REQUEST", reason="invalid_public_url") from None
    return list(dict.fromkeys(urls))



# ------------------------------------------------------------------
# Filter contract (H3) for the Exa Direct path.
#
# Exa enforces includeDomains/startPublishedDate/endPublishedDate natively.
# Its documentation leaves subdomain inclusion, wildcard apex matching, path
# prefix boundaries, inclusive bounds and undated results unspecified. CK
# therefore only removes rows that violate the filter under *every* documented
# reading (host at a label boundary, permissive path prefix, closed date
# interval with day-precision tolerance). Rows without a verifiable date stay
# native-only and are counted, never silently presented as locally verified.
# ------------------------------------------------------------------
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def canonical_host(host):
    """Lower-case, strip one trailing dot and IDNA-encode; None if not representable."""
    if not isinstance(host, str):
        return None
    host = host.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or any(ord(c) < 33 or ord(c) == 127 for c in host):
        return None
    try:
        return host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None


def _domain_rule(entry):
    base = entry.strip()
    if base.startswith("*."):
        base = base[2:]
    host, _, path = base.partition("/")
    host = canonical_host(host)
    try:
        literal = ipaddress.ip_address(host) if host else None
    except ValueError:
        literal = None
    prefix = unquote("/" + path).lower().rstrip("/") if path else ""
    return host, literal is not None, prefix


def _result_location(url):
    """(canonical host, path) of a full http(s) result URL, or None if unverifiable."""
    if not isinstance(url, str) or not url or any(ord(c) < 33 or ord(c) == 127 for c in url):
        return None
    try:
        parts = urlsplit(url)
        parts.port  # Raises for malformed ports.
    except ValueError:
        return None
    if (parts.scheme.lower() not in {"http", "https"} or not parts.hostname
            or parts.username is not None or parts.password is not None):
        return None
    host = canonical_host(parts.hostname)
    return (host, unquote(parts.path or "/").lower()) if host else None


def domain_matches(url, include_domains):
    """True/False for a verifiable URL, None if the URL itself cannot be verified."""
    location = _result_location(url)
    if location is None:
        return None
    host, path = location
    for entry in include_domains:
        rule_host, literal, prefix = _domain_rule(entry)
        if not rule_host:
            continue
        if host != rule_host and (literal or not host.endswith("." + rule_host)):
            continue
        if not prefix or path.startswith(prefix):
            return True
    return False


def _instant(value):
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        if _DATE_ONLY_RE.fullmatch(text):
            return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        moment = datetime.fromisoformat(text[:-1] + "+00:00" if text[-1] in "Zz" else text)
        return moment.astimezone(timezone.utc) if moment.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def published_window(value):
    """Earliest/latest UTC instant a provider publication date can denote, or None.

    Exa returns day-precision dates as T00:00:00.000Z, so a date-only value or an
    exact UTC midnight is treated as the whole UTC day. A timestamp without
    offset has an unknown zone and is unverifiable.
    """
    moment = _instant(value)
    if moment is None:
        return None
    if (moment.hour, moment.minute, moment.second, moment.microsecond) == (0, 0, 0, 0):
        return moment, moment + timedelta(days=1, microseconds=-1)
    return moment, moment


def enforce_filters(result, request):
    """Drop provable filter violations from a Direct Exa search envelope.

    Adds ``filter_validation`` only when rows were dropped or could not be
    verified, so unchanged results keep their exact v0.3.2 shape. A non-empty
    provider list that is dropped entirely raises SEARCH_FILTER_UNVERIFIABLE,
    which stays distinguishable from a genuine empty result.
    """
    if not request.has_filters:
        return result
    start = _instant(request.start_published_date)
    end = _instant(request.end_published_date)
    dated = bool(request.start_published_date or request.end_published_date)
    bounds_ok = (start is not None or not request.start_published_date) and \
                (end is not None or not request.end_published_date)
    kept, dropped, unverified = [], {}, 0
    for item in result["results"]:
        reason = None
        if request.include_domains:
            match = domain_matches(item.get("url"), request.include_domains)
            reason = "invalid_url" if match is None else (None if match else "domain_mismatch")
        if reason is None and dated:
            window = published_window(item.get("published_at")) if bounds_ok else None
            if window is None:
                unverified += 1
            elif (start is not None and window[1] < start) or (end is not None and window[0] > end):
                reason = "outside_date_range"
        if reason:
            dropped[reason] = dropped.get(reason, 0) + 1
        else:
            kept.append(item)
    received = len(result["results"])
    if received and not kept:
        error = ExaError("SEARCH_FILTER_UNVERIFIABLE", reason="all_results_failed_filter_validation")
        error.attempts = [{"provider": result.get("provider"), "outcome": "filtered_out",
                           "received": received, "dropped": dropped}]
        raise error
    if dropped or unverified:
        result["filter_validation"] = {
            "enforcement": "provider_native",
            "local_checks": [name for name, active in (("domain", bool(request.include_domains)),
                                                       ("published_date", dated)) if active],
            "received": received, "returned": len(kept),
            "dropped": dropped, "unverified_published_date": unverified,
        }
    result["results"] = kept
    return result


def now():
    return datetime.now(timezone.utc).isoformat()


def usage(data):
    # Exa documents costDollars as an estimate, NOT an exact billing meter.
    cost = data.get("costDollars")
    def numeric_cost(value, depth=0):
        if isinstance(value, (float, int)) and not isinstance(value, bool):
            return value if 0 <= value < float("inf") else None
        if isinstance(value, dict) and depth < 3:
            return {k: numeric_cost(v, depth + 1) for k, v in value.items()
                    if k in {"total", "search", "neural", "keyword", "summary", "contents", "text", "highlights"}}
        return None
    cost = numeric_cost(cost)
    return {"estimated_cost_dollars": cost, "billing_exact": False} if isinstance(cost, dict) else None


def page(item, provider, request_url=None):
    text = item.get("text")
    if not isinstance(text, str):
        highlights = item.get("highlights", [])
        text = "\n".join(h for h in highlights if isinstance(h, str)) if isinstance(highlights, list) else ""
    def string(name, limit):
        value = item.get(name)
        return value[:limit] if isinstance(value, str) else None
    return {"provider": provider, "url": string("url", 2048) or request_url, "requested_url": request_url,
            "title": string("title", 500), "text": text[:MAX_TEXT], "author": string("author", 500),
            "published_at": string("publishedDate", 100), "fetched_at": now(), "complete": None,
            "completeness": "unknown", "truncated": len(text) >= MAX_TEXT, "usage": None}


def envelope(provider, results, data=None, raw=None):
    data = data or {}
    request_id = data.get("requestId")
    return {"provider": provider, "results": results, "fetched_at": now(),
            "usage": usage(data), "request_id": request_id[:200] if isinstance(request_id, str) else None, "raw_text": raw,
            "fallbacks": []}


class SearchProvider(Protocol):
    async def search(self, request: SearchRequest, *, deep: bool = False) -> dict: ...
    async def contents(self, urls: list[str]) -> dict: ...


class HTTPReader(Protocol):
    """Optional future reader must pin public DNS, validate redirects and bound I/O.

    The browser PoC's HTTP extractor is experimental; no local reader is enabled
    by default. Its implementation must not import Playwright into production.
    """
    async def contents(self, urls: list[str]) -> dict: ...


class DirectExaApiProvider:
    name = "exa_direct"
    filter_capable = True  # includeDomains and published-date filters are native.

    def __init__(self, key: str, *, transport=None):
        self._key = key
        self._transport = transport

    async def _post(self, endpoint, payload, timeout=REQUEST_SECONDS):
        if not self._key:
            raise ExaError("EXA_AUTH_ERROR", reason="api_key_missing")

        async def send(client):
            async with client.stream("POST", "https://api.exa.ai/" + endpoint,
                                     headers={"x-api-key": self._key}, json=payload, timeout=timeout) as response:
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise ExaError("EXA_UNAVAILABLE", reason="response_size_limit")
                try:
                    if endpoint == "contents":
                        data = _FETCH_JSON.decode(body.decode("utf-8-sig"))
                    else:
                        data = json.loads(body)
                except (ValueError, UnicodeError):
                    data = None
                if response.status_code != 200:
                    raise classify(response.status_code, data)
                if isinstance(data, dict) and data.get("error"):
                    error = classify(response.status_code, data)
                    if endpoint == "contents" and error.code == "EXA_UNKNOWN_ERROR":
                        raise ExaError("EXA_UNAVAILABLE", reason="malformed_response")
                    raise error
                if not isinstance(data, dict) or not isinstance(data.get("results"), list):
                    raise ExaError("EXA_UNAVAILABLE", reason="malformed_response")
                return redact(data, self._key)

        try:
            if self._transport is not None:
                async with httpx.AsyncClient(transport=self._transport, trust_env=False,
                                             follow_redirects=False, timeout=timeout) as client:
                    return await send(client)
            return await send(_shared_http_client())
        except Exception as error:
            if endpoint == "contents" and isinstance(error, RecursionError):
                raise ExaError("EXA_UNAVAILABLE", reason="malformed_response") from None
            raise exception_error(error) from None

    async def search(self, request, *, deep=False):
        payload = {"query": request.query, "objective": request.objective,
                   "numResults": request.num_results, "type": "deep" if deep else "auto",
                   "contents": {"highlights": {"maxCharacters": 1500}}}
        if request.start_published_date:
            payload["startPublishedDate"] = request.start_published_date
        if request.end_published_date:
            payload["endPublishedDate"] = request.end_published_date
        if request.include_domains:
            payload["includeDomains"] = list(request.include_domains)
        if deep:
            payload["outputSchema"] = {"type": "text", "description": "Concise evidence-based answer with source citations."}
        data = await self._post("search", payload, DEEP_SECONDS if deep else REQUEST_SECONDS)
        rows = data["results"][:request.num_results]
        # A row is usable only as an object with a source URL string (WP8-04).
        usable = [i for i in rows if isinstance(i, dict) and isinstance(i.get("url"), str) and i["url"].strip()]
        if rows and not usable:
            raise ExaError("EXA_UNAVAILABLE", reason="malformed_response")
        result = envelope(self.name, [page(i, self.name) for i in usable], data)
        if len(usable) < len(rows):
            result["result_validation"] = {"received": len(rows), "returned": len(usable),
                                           "dropped": {"malformed_result": len(rows) - len(usable)}}
        if deep:
            output = data.get("output")
            if isinstance(output, dict):
                content = output.get("content")
                result["output"] = {"content": content[:MAX_TOTAL_TEXT] if isinstance(content, str) else None,
                                    "grounding": []}
                result["output_truncated"] = isinstance(content, str) and len(content) > MAX_TOTAL_TEXT
                grounding = output.get("grounding", [])
                for evidence in grounding[:20] if isinstance(grounding, list) else []:
                    if not isinstance(evidence, dict):
                        continue
                    citations = evidence.get("citations", [])
                    result["output"]["grounding"].append({
                        "field": str(evidence.get("field", ""))[:200],
                        "citations": [{k: v[:2048] for k, v in c.items() if k in {"title", "url"} and isinstance(v, str)}
                                      for c in (citations[:20] if isinstance(citations, list) else []) if isinstance(c, dict)]})
            else:
                result["output"] = None
        return result

    async def contents(self, urls):
        urls = checked_urls(urls)
        data = await self._post("contents", {"urls": urls, "text": {"maxCharacters": MAX_TEXT}})
        return envelope(self.name, _fetch_pages(urls, self.name, [data]), data)


def parse_remote(raw):
    """Parse the observed MCP Title/URL text, or structured JSON; keep source order."""
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        data = None
    if isinstance(data, dict):
        data = data.get("results")
    if isinstance(data, list):
        return [i for i in data if isinstance(i, dict)], True
    entries = []
    current = None
    lines = raw.splitlines()
    for index, line in enumerate(lines):
        match = re.match(r"^(?:#{1,3}\s*)?Title:\s*(.*)", line, re.I)
        if not match and index + 1 < len(lines) and re.match(r"^URL:\s*https?://", lines[index + 1], re.I):
            # Observed Fetch format: '# Page title' immediately followed by URL.
            match = re.match(r"^#{1,3}\s+(.+)$", line)
        if match:
            if current and current.get("url"):
                entries.append(current)
            current = {"title": match.group(1), "text": ""}
        elif current is not None:
            match = re.match(r"^URL:\s*(\S+)", line, re.I)
            if match:
                current["url"] = match.group(1)
            else:
                published = re.match(r"^Published:\s*(.+)$", line, re.I)
                if published and not current.get("publishedDate"):
                    current["publishedDate"] = published.group(1).strip()
                else:
                    current["text"] += line + "\n"
    if current and current.get("url"):
        entries.append(current)
    return entries, bool(entries)


# Fetch has a stricter wire contract than search. Never collapse duplicate
# keys to "last wins". Keep only the claims of an invalid row so that it
# still vetoes any other row claiming the same source.
_INVALID = object()


def _fetch_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            return {_INVALID: [v for k, v in pairs if k in ("url", "id")]}
        result[name] = value
    return result


def _invalid_constant(value):
    raise ValueError("Invalid JSON constant")


_FETCH_JSON = json.JSONDecoder(object_pairs_hook=_fetch_object, parse_constant=_invalid_constant)


def _successful(value):
    status = value.get("status", "success")
    return (_INVALID not in value and value.get("error") is None
            and value.get("success", True) is True and value.get("isError", False) is False
            and value.get("is_error", False) is False
            and isinstance(status, str) and status.lower() == "success")


def _fetch_text(row):
    text = row.get("text")
    if text is not None and not isinstance(text, str):
        return None
    if not text or not text.strip():
        highlights = row.get("highlights")
        if not isinstance(highlights, list):
            return None
        text = "\n".join(h for h in highlights if isinstance(h, str) and h.strip())
    if not text[:MAX_TEXT].strip():
        return None
    # JSON escape sequences may decode to lone surrogates, invalid in MCP text.
    for field in (text, row.get("title"), row.get("author"), row.get("publishedDate")):
        if isinstance(field, str) and re.search(r"[\ud800-\udfff]", field):
            return None
    return text


def url_key(url):
    """Match only the established spelling variants, never infer redirects."""
    if not isinstance(url, str) or not url or len(url) > 2048 or re.search(r"[\s\x00-\x1f\x7f]", url):
        return None
    try:
        p = urlsplit(url)
        scheme, host, port = p.scheme.lower(), (p.hostname or "").lower(), p.port
    except ValueError:
        return None
    if scheme not in ("http", "https") or not host or p.username is not None:
        return None
    if port not in (None, 80 if scheme == "http" else 443):
        return None
    return scheme, host, p.path.rstrip("/"), p.query


def _claims(row):
    return row.get(_INVALID, (row.get("url"), row.get("id")))


def _index_claims(rows, wanted, index):
    """Index only requested keys. None means a conflict or a second claimant."""
    for row in rows:
        if not isinstance(row, dict):
            continue
        url, ident = row.get("url"), row.get("id")
        key, other = url_key(url), url_key(ident)
        if url in (None, ""):
            key = other
        # A non-URL provider ID may accompany a matching URL, never replace it.
        opaque = isinstance(ident, str) and not re.search(r"[:/]", ident)
        if key is not None and (ident is None or opaque or key == other):
            if key in wanted:
                index[key] = row if key not in index else None
        elif key is not None or other is not None or _INVALID in row:
            for claim in _claims(row):
                named = url_key(claim)
                if named in wanted:
                    index[named] = None


def _page_error(status):
    detail = status.get("error")
    tag = detail.get("tag") if isinstance(detail, dict) else None
    if tag in ("CRAWL_TIMEOUT", "CRAWL_LIVECRAWL_TIMEOUT"):
        return "EXA_TIMEOUT"
    if tag in ("UNSUPPORTED_URL", "CRAWL_NOT_FOUND", "CRAWL_HTTP_403"):
        return "EXA_INVALID_REQUEST"
    return "EXA_UNAVAILABLE"


def _fetch_pages(urls, provider, documents):
    """Apply one identity, status and content policy across all response blocks."""
    keys = [url_key(url) for url in urls]
    wanted = set(keys) - {None}
    items, statuses = {}, {}
    malformed = nonempty = False
    for doc in documents:
        if isinstance(doc, list):
            doc = {"results": doc}
        if (not isinstance(doc, dict) or not _successful(doc)
                or not isinstance(doc.get("results"), list) or not isinstance(doc.get("statuses", []), list)):
            malformed = True
            continue
        # A detached failure with no usable source cannot safely be scoped.
        if any(not isinstance(s, dict) or not any(url_key(v) for v in _claims(s))
               for s in doc.get("statuses", [])):
            malformed = True
            continue
        rows = doc["results"]
        if rows and not any(isinstance(row, dict) for row in rows):
            malformed = True
            continue
        nonempty |= bool(rows)
        _index_claims(rows, wanted, items)
        _index_claims(doc.get("statuses", []), wanted, statuses)

    remote = provider == RemoteExaMcpProvider.name
    pages = []
    for url, key in zip(urls, keys):
        row = items.get(key)
        status = statuses.get(key)
        status_ok = key not in statuses or (status is not None and "status" in status and _successful(status))
        unique = row is not None and keys.count(key) == 1
        text = _fetch_text(row) if unique and status_ok and _successful(row) else None
        if text:
            pages.append(page({**row, "text": text}, provider, url))
            continue
        reason = "page_content_unavailable"
        if remote and not unique:
            if not nonempty:
                reason = "malformed_remote_result" if malformed else "empty_remote_result"
            else:
                reason = "unmapped_remote_batch_result" if len(urls) > 1 else "unmapped_remote_result"
        code = "EXA_UNAVAILABLE"
        if not remote:
            code = _page_error(status or {})
            if code == "EXA_UNAVAILABLE" and unique:
                code = _page_error(row)
        failed = page({}, provider, url)
        failed["error"] = ExaError(code, reason=reason).as_dict()
        pages.append(failed)
    return pages


_SOURCE = re.compile(r"^URL\s*:\s*(.*)$", re.I)
_TITLE = re.compile(r"^(?:#{1,3}\s*)?Title\s*:\s*(.*)$", re.I)
_METADATA = re.compile(r"^(?:error|status|success|id|published|results)\s*:", re.I)
_JSON_LINE = re.compile(r'^(?:\{\s*(?:"|$|\})|\[\s*(?:[\]{"\d-]|null|true|false|$)|[~\x60]{3}\s*json\b)', re.I)


def _remote_text_rows(raw):
    """Return None only for plain text. A broken source invalidates its entry."""
    lines = raw.splitlines()
    rows = []
    current = None
    structured = False
    for i, line in enumerate(lines):
        stripped = line.strip()
        title = _TITLE.match(stripped)
        if not title and i + 1 < len(lines) and _SOURCE.match(lines[i + 1].strip()):
            title = re.match(r"^#{1,3}\s+(.+)$", stripped)
        source = _SOURCE.match(stripped)
        if title:
            structured = True
            current = {"title": title[1], "text": []}
            rows.append(current)
        elif source:
            structured = True
            if current is None or "url" in current:
                if current is not None:
                    current["error"] = True
                rows.append({"url": source[1], "error": True})
            else:
                current["url"] = source[1]
        elif current is not None and stripped.lower().startswith("published:"):
            current["publishedDate"] = stripped.partition(":")[2].strip()
        elif _METADATA.match(stripped) or _JSON_LINE.match(stripped):
            structured = True
            if current is not None:
                current["error"] = True
            elif _METADATA.match(stripped):
                return []
        elif current is not None:
            if stripped and "url" not in current:
                current["error"] = True
            current["text"].append(line + "\n")
    if not structured:
        return None
    for row in rows:
        if "text" in row:
            row["text"] = "".join(row["text"])
    return rows


def _remote_documents(blocks):
    for raw in blocks:
        text = raw.strip().removeprefix("\ufeff").lstrip()
        if not text:
            continue
        if text.startswith(("{", "[")) and not re.match(r"^\[[^\]\n]*\]\(", text):
            # Also accept complete whitespace-separated JSON documents from
            # older transports. Never reinterpret an incomplete block as prose.
            try:
                offset = 0
                while offset < len(text):
                    doc, offset = _FETCH_JSON.raw_decode(text, offset)
                    if offset < len(text) and not text[offset].isspace():
                        raise ValueError()
                    yield doc if isinstance(doc, (list, dict)) else None
                    while offset < len(text) and text[offset].isspace():
                        offset += 1
            except (ValueError, RecursionError):
                yield None
            continue
        if text.startswith('"') or text in ("true", "false", "null") or re.fullmatch(r"-?\d+(\.\d+)?([Ee][+-]?\d+)?", text):
            yield None
            continue
        rows = _remote_text_rows(raw)
        yield raw if rows is None else rows or None


class RemoteExaMcpProvider:
    name = "exa_remote_mcp"
    filter_capable = False  # Filtered requests are never sent here.

    def __init__(self, call: Callable[[str, dict], Awaitable[str | tuple[str, ...]]], secret=""):
        self.call = call
        self._secret = secret

    async def _call(self, tool, args):
        try:
            raw = await asyncio.wait_for(self.call(tool, args), REQUEST_SECONDS)
            if tool == "web_fetch_exa" and isinstance(raw, tuple):
                if (all(isinstance(block, str) for block in raw)
                        and sum(len(block.encode("utf-8")) + 1 for block in raw) <= MAX_RESPONSE_BYTES):
                    return tuple(redact(block, self._secret) for block in raw)
                raise ExaError("EXA_UNAVAILABLE", reason="malformed_or_oversized_remote_response")
            if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_RESPONSE_BYTES:
                raise ExaError("EXA_UNAVAILABLE", reason="malformed_or_oversized_remote_response")
            return redact(raw, self._secret)
        except Exception as error:
            raise exception_error(error) from None

    async def search(self, request, *, deep=False):
        if deep:
            raise ExaError("EXA_UNAVAILABLE", reason="remote_deep_not_supported")
        if request.has_filters:
            raise ExaError("EXA_INVALID_REQUEST", reason="filters_require_direct")
        raw = await self._call("web_search_exa", {"query": request.query,
                               "numResults": request.num_results, "objective": request.objective})
        items, parsed = parse_remote(raw)
        result = envelope(self.name, [page(i, self.name) for i in items[:request.num_results]], raw=raw)
        result["metadata_parsed"] = parsed
        return result

    async def contents(self, urls):
        urls = checked_urls(urls)
        raw = await self._call("web_fetch_exa", {"urls": urls, "maxCharacters": MAX_TEXT})
        blocks = (raw,) if isinstance(raw, str) else raw
        documents = _remote_documents(blocks)
        first = next(documents, [])
        if isinstance(first, str) and len(blocks) == len(urls) == 1:
            # Only a single unstructured block may rely on the request context.
            value = page({"text": first}, self.name, urls[0])
            if value["text"].strip():
                return envelope(self.name, [value], raw=value["text"])
        return envelope(self.name, _fetch_pages(urls, self.name, itertools.chain([first], documents)))


class CircuitBreaker:
    """Direct Exa account breaker for quota and rate limits; owned by ExaRouter only.

    Open: every check raises with the original code and never extends the cooldown.
    Half-open (cooldown elapsed): exactly one caller receives a probe token, concurrent
    callers are still rejected as open. A probe success closes the breaker; a quota or
    rate failure reopens it; any other outcome (other errors, skip, cancellation)
    releases the probe and keeps it half-open. Remote Exa has no breaker: it is the
    last attempt, so a breaker would only replace its error with a faster one.
    """
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._until = 0
        self._code = None
        self._probe = None
        self._tokens = itertools.count(1)
        self._lock = threading.Lock()

    def check(self):
        """Raise while open; return a probe token in half-open state, else None."""
        with self._lock:
            current = self.clock()
            if current < self._until:
                raise ExaError(self._code, reason="direct_circuit_open")
            if self._code is None:
                return None
            if self._probe is not None and current < self._probe[1]:
                raise ExaError(self._code, reason="direct_circuit_open")
            token = next(self._tokens)
            self._probe = (token, current + PROBE_LEASE_SECONDS)
            return token

    def record(self, error, config):
        if error.reason == "direct_circuit_open":
            return  # Reading an open circuit must not restart its cooldown.
        cooldown = {"EXA_QUOTA_EXHAUSTED": config.quota_cooldown,
                    "EXA_RATE_LIMITED": config.rate_cooldown}.get(error.code)
        if cooldown:
            with self._lock:
                until = self.clock() + cooldown
                if until >= self._until:
                    self._until, self._code = until, error.code
                self._probe = None

    def succeed(self, probe):
        """Only the current probe may close the breaker (not a request started earlier)."""
        with self._lock:
            if probe is not None and self._probe is not None and self._probe[0] == probe:
                self._until, self._code, self._probe = 0, None, None

    def release(self, probe):
        with self._lock:
            if probe is not None and self._probe is not None and self._probe[0] == probe:
                self._probe = None


class Deadline:
    """Monotonic total budget for one tool call, passed down to every attempt."""
    def __init__(self, seconds, *, clock=time.monotonic, expires=None):
        self.clock = clock
        self.expires = clock() + seconds if expires is None else expires

    def remaining(self):
        return max(0.0, self.expires - self.clock())

    def child(self, seconds):
        return Deadline(0, clock=self.clock, expires=min(self.expires, self.clock() + seconds))

    def budget(self, limit, reserve=DEADLINE_RESERVE_SECONDS):
        """Seconds for the next attempt, or None if it must be skipped.

        Call again after any waiting or persistence step: the result always
        reflects the time actually left.
        """
        available = self.remaining() - reserve
        if available < min(limit, MIN_ATTEMPT_SECONDS):
            return None
        return min(limit, available)


_circuits = {}
_circuit_lock = threading.Lock()


def shared_circuit(config):
    identity = (hashlib.sha256(config.key.encode()).hexdigest(), config.quota_cooldown, config.rate_cooldown)
    with _circuit_lock:
        if identity not in _circuits:
            # Configuration/key changes should not retain an unlimited credential cache.
            if len(_circuits) >= 16:
                _circuits.clear()
            _circuits[identity] = CircuitBreaker()
        return _circuits[identity]


class ExaRouter:
    def __init__(self, config, remote, *, direct=None, circuit=None, http_reader=None, clock=time.monotonic):
        self.config = config
        self.direct = direct or DirectExaApiProvider(config.key)
        self.remote = remote
        self.circuit = circuit or shared_circuit(config)
        self.http_reader = http_reader
        self.clock = clock

    @staticmethod
    async def _attempt(call, limit, deadline):
        """One provider attempt bounded by its own limit and the remaining total budget."""
        timeout = limit if deadline is None else deadline.budget(limit)
        if timeout is None:
            raise ExaError("EXA_TIMEOUT", reason="skipped_deadline")
        try:
            return await asyncio.wait_for(call(), timeout)
        except TimeoutError:
            raise ExaError("EXA_TIMEOUT", reason="deadline_exceeded" if timeout < limit else None) from None

    async def _run(self, method, argument, *, deadline=None, **kwargs):
        fallbacks = []
        filtered = bool(getattr(argument, "has_filters", False))
        limit = DEEP_SECONDS if kwargs.get("deep") else REQUEST_SECONDS
        if self.config.mode != "remote_mcp" and (self.config.key or self.config.mode == "direct"):
            probe = None
            try:
                if deadline is not None and deadline.budget(limit) is None:
                    # Skipped attempts are reported, never sent and never counted.
                    raise ExaError("EXA_TIMEOUT", reason="skipped_deadline")
                if filtered and not getattr(self.direct, "filter_capable", True):
                    raise ExaError("EXA_INVALID_REQUEST", reason="filters_unsupported")
                probe = self.circuit.check()
                result = await self._attempt(lambda: getattr(self.direct, method)(argument, **kwargs),
                                             limit, deadline)
            except Exception as failure:
                error = exception_error(failure)
                self.circuit.record(error, self.config)
                if filtered:
                    if self.config.mode == "auto":
                        error.attempts = fallbacks + [{"provider": "exa_remote_mcp",
                                                       "reason": "filters_require_direct"}]
                    raise error from None
                if self.config.mode == "direct" or error.code not in RETRYABLE or kwargs.get("deep"):
                    raise error from None
                fallbacks.append({"provider": "exa_direct", **error.as_dict()})
            else:
                self.circuit.succeed(probe)
                if method == "search" and filtered and not kwargs.get("deep"):
                    result = enforce_filters(result, argument)
                # URL errors are not account errors. Remote failures must never
                # be reclassified as Direct failures or retried a second time.
                if method == "contents" and self.config.mode == "auto":
                    failed = [p["requested_url"] for p in result["results"]
                              if p.get("error", {}).get("code") in RETRYABLE]
                    if failed:
                        events = [{"provider": "exa_direct", "reason": "partial_contents_failure",
                                   "failed_urls": failed}]
                        try:
                            replacement = await self._remote_fetch(failed, events, deadline)
                        except ExaError as error:
                            if len(failed) == len(result["results"]):
                                raise
                            result["fallbacks"] = events + [{"provider": "exa_remote_mcp", **error.as_dict()}]
                        else:
                            mapping = {p["requested_url"]: p for p in replacement["results"]}
                            result["results"] = [mapping.get(p["requested_url"], p) for p in result["results"]]
                            result["fallbacks"] = replacement["fallbacks"]
                            result["fallback_usage"] = replacement["usage"]
                return result
            finally:
                self.circuit.release(probe)
        if method == "contents":
            return await self._remote_fetch(argument, fallbacks, deadline)
        if filtered and not getattr(self.remote, "filter_capable", False):
            raise ExaError("EXA_INVALID_REQUEST", reason="filters_require_direct")
        try:
            if deadline is None:
                result = await self.remote.search(argument, **kwargs)
            else:
                result = await self._attempt(lambda: self.remote.search(argument, **kwargs),
                                             REQUEST_SECONDS, deadline)
        except ExaError as error:
            error.attempts = fallbacks + [{"provider": "exa_remote_mcp", **error.as_dict()}]
            raise
        result["fallbacks"] = fallbacks
        return result

    async def _read(self, urls, fallbacks, deadline):
        try:
            return await self._attempt(lambda: self.http_reader.contents(urls), REQUEST_SECONDS, deadline)
        except ExaError as error:
            error.attempts = fallbacks + [{"provider": getattr(self.http_reader, "name", "http_reader"),
                                           **error.as_dict()}]
            raise

    async def _remote_fetch(self, urls, fallbacks, deadline=None):
        try:
            if deadline is None:
                result = await self.remote.contents(urls)
            else:
                result = await self._attempt(lambda: self.remote.contents(urls), REQUEST_SECONDS, deadline)
        except ExaError as error:
            if self.http_reader is None or error.code not in RETRYABLE:
                error.attempts = fallbacks + [{"provider": "exa_remote_mcp", **error.as_dict()}]
                raise
            fallbacks.append({"provider": "exa_remote_mcp", **error.as_dict()})
            result = await self._read(urls, fallbacks, deadline)
        else:
            failed = [p["requested_url"] for p in result["results"]
                      if p.get("error", {}).get("code") in RETRYABLE]
            if failed and self.http_reader is not None:
                replacement = await self._read(failed, fallbacks, deadline)
                mapping = {p["requested_url"]: p for p in replacement["results"]}
                result["results"] = [mapping.get(p["requested_url"], p) for p in result["results"]]
                fallbacks.append({"provider": "exa_remote_mcp", "reason": "partial_contents_failure"})
        result["fallbacks"] = fallbacks
        return result

    async def search(self, request, *, deep=False, deadline=None):
        # web_search (and the search step of the pipeline) runs under one total
        # deadline; Deep keeps its single 65 s attempt.
        if deadline is None and not deep:
            deadline = Deadline(SEARCH_TOTAL_SECONDS, clock=self.clock)
        return await self._run("search", request, deadline=deadline, deep=deep)

    async def contents(self, urls, *, deadline=None):
        # Standalone web_fetch keeps its per-attempt limits (deadline None).
        return await self._run("contents", checked_urls(urls), deadline=deadline)

    async def search_and_fetch(self, query, num_results=10, fetch_top=5):
        deadline = Deadline(PIPELINE_SECONDS, clock=self.clock)

        async def pipeline():
            search = await self.search(SearchRequest(query, num_results),
                                       deadline=deadline.child(SEARCH_TOTAL_SECONDS))
            urls = []
            for p in search["results"]:
                url = p.get("url")
                if url and url not in urls:
                    try:
                        checked_urls([url])
                    except ExaError:
                        continue
                    urls.append(url)
            urls = urls[:max(0, min(fetch_top, MAX_FETCH, num_results))]
            fetched = await self.contents(urls, deadline=deadline) if urls else envelope("none", [])
            budget = MAX_TOTAL_TEXT
            for p in search["results"]:
                text = p["text"]
                p["text"] = text[:min(1000, budget)]
                p["truncated"] |= len(text) > len(p["text"])
                budget -= len(p["text"])
            for index, p in enumerate(fetched["results"]):
                text = p["text"]
                allowance = budget // (len(fetched["results"]) - index)
                p["text"] = text[:allowance]
                p["truncated"] |= len(text) > allowance
                budget -= len(p["text"])
            # Don't duplicate opaque remote strings alongside structured bounded text.
            search.pop("raw_text", None)
            fetched.pop("raw_text", None)
            return redact({"query": query, "search": search, "contents": fetched,
                    "limits": {"num_results": MAX_RESULTS, "fetch_top": MAX_FETCH,
                               "total_text_characters": MAX_TOTAL_TEXT, "timeout_seconds": PIPELINE_SECONDS}}, self.config.key)
        try:
            return await asyncio.wait_for(pipeline(), PIPELINE_SECONDS)
        except TimeoutError:
            raise ExaError("EXA_TIMEOUT", reason="pipeline_timeout") from None
        except ExaError as error:
            if error.reason in DEADLINE_REASONS and deadline.budget(REQUEST_SECONDS) is None:
                # The 90 s pipeline budget is exhausted: keep the historical reason.
                timeout = ExaError("EXA_TIMEOUT", reason="pipeline_timeout")
                timeout.attempts = error.attempts
                raise timeout from None
            raise


def render(result):
    if result.get("raw_text") is not None:
        return result["raw_text"]
    # Keep readable Title/URL/Published text blocks.
    return "\n\n".join("Title: " + str(p.get("title") or "") + "\nURL: " + str(p.get("url") or "")
                        + "\nPublished: " + str(p.get("published_at") or "") + "\n" + p["text"]
                        for p in result["results"] if not p.get("error"))
