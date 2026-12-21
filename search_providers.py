"""Bounded search provider adapters for CK MCP v0.5.0.

Implements DeepSeek Search, Tavily Keyless, and Parallel Keyless (MCP) adapters
behind a common SearchAdapter protocol. Exa remains unchanged in exa_provider.py.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime
import json
import math
import re
import time
from typing import Any, Protocol
import weakref
import zlib

import httpx
import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from exa_provider import (
    MAX_RESPONSE_BYTES,
    SearchRequest,
    _instant,
    _result_location,
    redact,
)

MAX_TITLE_CHARS = 500
MAX_TEXT_CHARS = 1500
MAX_URL_CHARS = 2048
MAX_DEEPSEEK_QUERY_CHARS = 10000
MAX_RETRY_AFTER_SECONDS = 3600
# Handshake, notifications, tool call, schema lookup and two reconnects fit easily.
MAX_MCP_REQUESTS = 12
_DECODE_STEP_BYTES = 64 * 1024
_SURROGATES = re.compile("[\ud800-\udfff]")

DEEPSEEK_SEARCH_URL = "https://api.deepseek.com/v1/tools/search"
TAVILY_SEARCH_URL = "https://api.tavily.com/search"
PARALLEL_MCP_URL = "https://mcp.parallel.ai/mcp"

DEEPSEEK_OPERATOR_CONFLICT_RE = re.compile(
    r"(?:^|\s)(?:-?site:|lang:|after:|before:)|\bOR\b"
)

_http_clients: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] = (
    weakref.WeakKeyDictionary()
)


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


@dataclass(frozen=True)
class Capabilities:
    index_family: str
    dates: bool
    max_domains: int
    domain_paths: bool
    paid_microusd: int
    timeout: float
    limits: tuple[int, int, int]  # (minute, day, month)


class SearchAdapter(Protocol):
    name: str
    caps: Capabilities

    async def search(self, request: SearchRequest, timeout: float) -> list[dict]: ...


class SearchProviderError(Exception):
    """Fixed, non-secret provider error classification; never retains raw bodies or secrets."""

    def __init__(
        self,
        code: str,
        *,
        http_status: int | None = None,
        reason: str | None = None,
        retry_after: int | None = None,
    ) -> None:
        self.code = code
        self.http_status = http_status
        self.reason = reason
        self.retry_after = retry_after
        super().__init__(code)


def _parse_retry_after(value: str | None) -> int | None:
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        seconds = int(cleaned)
        return max(1, min(seconds, MAX_RETRY_AFTER_SECONDS))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(cleaned)
        delta = math.ceil(dt.timestamp() - time.time())
        return max(1, min(delta, MAX_RETRY_AFTER_SECONDS))
    except (ValueError, TypeError, OverflowError):
        return None


def classify_http_status(
    status: int,
    *,
    extra_quota_statuses: frozenset[int] = frozenset(),
    retry_after: str | None = None,
) -> SearchProviderError:
    if status == 402 or status in extra_quota_statuses:
        return SearchProviderError("SEARCH_PROVIDER_QUOTA_EXHAUSTED", http_status=status)
    if status in (401, 403):
        return SearchProviderError("SEARCH_PROVIDER_AUTH_ERROR", http_status=status)
    if status == 429:
        return SearchProviderError(
            "SEARCH_PROVIDER_RATE_LIMITED",
            http_status=status,
            retry_after=_parse_retry_after(retry_after),
        )
    if status in (408, 504):
        return SearchProviderError("SEARCH_PROVIDER_TIMEOUT", http_status=status)
    if status in (400, 404, 409, 422):
        return SearchProviderError("SEARCH_PROVIDER_REJECTED", http_status=status)
    if 300 <= status <= 399:
        return SearchProviderError(
            "SEARCH_PROVIDER_UNAVAILABLE", http_status=status, reason="redirect_not_allowed"
        )
    return SearchProviderError("SEARCH_PROVIDER_UNAVAILABLE", http_status=status)


def _clean_text(value: str) -> str:
    """Replace lone surrogates: they cannot be encoded and would void the whole answer."""
    return _SURROGATES.sub("\ufffd", value)


def _normalize_row(
    *,
    url: Any,
    title: Any,
    text: Any,
    text_kind: str,
    published_at: Any,
    secret: str = "",
) -> dict | None:
    if not isinstance(url, str):
        return None
    cleaned_url = url.strip()
    if not cleaned_url or len(cleaned_url) > MAX_URL_CHARS:
        return None
    if _SURROGATES.search(cleaned_url) or _result_location(cleaned_url) is None:
        return None

    norm_title = _clean_text(title.strip()[:MAX_TITLE_CHARS]) if isinstance(title, str) and title.strip() else None
    norm_text = _clean_text(text[:MAX_TEXT_CHARS]) if isinstance(text, str) else ""

    norm_date: str | None = None
    if isinstance(published_at, str) and published_at.strip():
        candidate = published_at.strip()
        if _instant(candidate) is not None:
            norm_date = candidate[:64]

    row = {
        "url": cleaned_url,
        "title": norm_title,
        "text": norm_text,
        "text_kind": text_kind,
        "published_at": norm_date,
    }
    return redact(row, secret) if secret else row


async def _post_json(
    url: str,
    payload: dict,
    *,
    headers: dict[str, str],
    timeout: float,
    secret: str = "",
    extra_quota_statuses: frozenset[int] = frozenset(),
    transport: httpx.AsyncBaseTransport | None = None,
) -> Any:
    async def send(client: httpx.AsyncClient) -> Any:
        async with client.stream(
            "POST", url, headers=headers, json=payload, timeout=timeout
        ) as response:
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > MAX_RESPONSE_BYTES:
                    raise SearchProviderError(
                        "SEARCH_PROVIDER_INVALID_RESPONSE",
                        http_status=response.status_code,
                        reason="response_size_limit",
                    )
            if response.status_code != 200:
                raise classify_http_status(
                    response.status_code,
                    extra_quota_statuses=extra_quota_statuses,
                    retry_after=response.headers.get("Retry-After"),
                )
            try:
                data = json.loads(body)
                return redact(data, secret) if secret else data
            except (ValueError, UnicodeError, RecursionError):
                raise SearchProviderError(
                    "SEARCH_PROVIDER_INVALID_RESPONSE",
                    http_status=200,
                    reason="invalid_json",
                ) from None

    try:
        if transport is not None:
            async with httpx.AsyncClient(
                transport=transport,
                trust_env=False,
                follow_redirects=False,
                timeout=timeout,
            ) as client:
                return await send(client)
        return await send(_shared_http_client())
    except SearchProviderError:
        raise
    except (TimeoutError, httpx.TimeoutException):
        raise SearchProviderError("SEARCH_PROVIDER_TIMEOUT") from None
    except (httpx.NetworkError, httpx.RemoteProtocolError, OSError):
        raise SearchProviderError("SEARCH_PROVIDER_UNAVAILABLE", reason="network_error") from None
    except Exception:
        raise SearchProviderError("SEARCH_PROVIDER_UNAVAILABLE") from None


def _shift_day(moment: datetime, days: int) -> str | None:
    try:
        return (moment + timedelta(days=days)).strftime("%Y-%m-%d")
    except OverflowError:
        return None


def build_deepseek_query(request: SearchRequest) -> str:
    """Build DeepSeek search query with wide operator pre-selection when filtered.

    At the edge of the calendar the date operator is left out. It only narrows
    the candidates; the strict local date check always runs.
    """
    parts = [request.query.strip()]
    if request.include_domains:
        if len(request.include_domains) == 1:
            parts.append(f"site:{request.include_domains[0]}")
        else:
            joined = " OR ".join(f"site:{d}" for d in request.include_domains)
            parts.append(f"({joined})")
    if request.start_published_date:
        start_dt = _instant(request.start_published_date)
        if start_dt is not None:
            wide_after = _shift_day(start_dt, -1)
            if wide_after:
                parts.append(f"after:{wide_after}")
    if request.end_published_date:
        end_dt = _instant(request.end_published_date)
        if end_dt is not None:
            wide_before = _shift_day(end_dt, 1)
            if wide_before:
                parts.append(f"before:{wide_before}")
    return " ".join(parts)


class DeepSeekSearchAdapter:
    """Optional paid DeepSeek Search REST adapter."""

    name = "deepseek"

    def __init__(
        self,
        api_key: str,
        *,
        caps: Capabilities,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._key = api_key
        self.caps = caps
        self._transport = transport

    def __repr__(self) -> str:
        return f"DeepSeekSearchAdapter(name={self.name!r})"

    async def search(self, request: SearchRequest, timeout: float) -> list[dict]:
        if not self._key:
            raise SearchProviderError("SEARCH_PROVIDER_AUTH_ERROR", reason="api_key_missing")
        built_query = build_deepseek_query(request)
        if len(built_query) > MAX_DEEPSEEK_QUERY_CHARS:
            raise SearchProviderError("SEARCH_PROVIDER_REJECTED", reason="query_too_long")

        count = 20 if request.has_filters else max(1, min(request.num_results, 20))
        payload = {
            "query": built_query,
            "count": count,
            "need_content": False,
        }
        data = await _post_json(
            DEEPSEEK_SEARCH_URL,
            payload,
            headers={"Authorization": f"Bearer {self._key}"},
            timeout=timeout,
            secret=self._key,
            transport=self._transport,
        )
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise SearchProviderError(
                "SEARCH_PROVIDER_INVALID_RESPONSE", http_status=200, reason="missing_results_list"
            )

        raw_rows = data["results"][:count]
        usable: list[dict] = []
        for item in raw_rows:
            if not isinstance(item, dict):
                continue
            summary = item.get("summary")
            snippet = item.get("snippet")
            text = summary if isinstance(summary, str) and summary.strip() else (
                snippet if isinstance(snippet, str) else ""
            )
            row = _normalize_row(
                url=item.get("url"),
                title=item.get("title"),
                text=text,
                text_kind="provider_summary",
                published_at=item.get("date"),
                secret=self._key,
            )
            if row is not None:
                usable.append(row)

        if raw_rows and not usable:
            raise SearchProviderError(
                "SEARCH_PROVIDER_INVALID_RESPONSE", http_status=200, reason="no_usable_results"
            )
        return usable


class TavilyKeylessAdapter:
    """Experimental Tavily Keyless REST adapter (no API key, no date filters)."""

    name = "tavily_keyless"

    def __init__(
        self,
        *,
        caps: Capabilities,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.caps = caps
        self._transport = transport

    def __repr__(self) -> str:
        return f"TavilyKeylessAdapter(name={self.name!r})"

    async def search(self, request: SearchRequest, timeout: float) -> list[dict]:
        max_results = max(1, min(request.num_results, 20))
        payload: dict[str, Any] = {
            "query": request.query,
            "max_results": max_results,
            "search_depth": "basic",
            "auto_parameters": False,
            "include_answer": False,
            "include_images": False,
            "include_raw_content": False,
        }
        if request.include_domains:
            payload["include_domains"] = list(request.include_domains)
            payload["include_domains_mode"] = "restrict"

        data = await _post_json(
            TAVILY_SEARCH_URL,
            payload,
            headers={"X-Tavily-Access-Mode": "keyless"},
            timeout=timeout,
            extra_quota_statuses=frozenset({432, 433}),
            transport=self._transport,
        )
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise SearchProviderError(
                "SEARCH_PROVIDER_INVALID_RESPONSE", http_status=200, reason="missing_results_list"
            )

        raw_rows = data["results"][:max_results]
        usable: list[dict] = []
        for item in raw_rows:
            if not isinstance(item, dict):
                continue
            row = _normalize_row(
                url=item.get("url"),
                title=item.get("title"),
                text=item.get("content"),
                text_kind="excerpt",
                published_at=None,  # Tavily published_date may be last-updated; never emitted.
            )
            if row is not None:
                usable.append(row)

        if raw_rows and not usable:
            raise SearchProviderError(
                "SEARCH_PROVIDER_INVALID_RESPONSE", http_status=200, reason="no_usable_results"
            )
        return usable


class _ByteLimitExceeded(Exception):
    pass


class _BoundedByteStream(httpx2.AsyncByteStream):
    """Decode gzip/deflate in small steps and count the decoded bytes.

    httpx would decode a whole chunk before any limit applies, so a small
    compressed body could expand to gigabytes in memory.
    """

    def __init__(self, inner: httpx2.AsyncByteStream, limit: int, *, compressed: bool = False, fail=None) -> None:
        self._inner = inner
        self._limit = limit
        self._seen = 0
        self._decoder = zlib.decompressobj(wbits=47) if compressed else None  # zlib or gzip header
        self._fail = fail or (lambda error: None)

    def _decoded(self, chunk: bytes):
        if self._decoder is None:
            yield chunk
            return
        while True:
            part = self._decoder.decompress(chunk, _DECODE_STEP_BYTES)
            chunk = self._decoder.unconsumed_tail
            if part:
                yield part
            if self._decoder.eof or (not chunk and len(part) < _DECODE_STEP_BYTES):
                return

    async def __aiter__(self):
        try:
            async for chunk in self._inner:
                for part in self._decoded(chunk):
                    self._seen += len(part)
                    if self._seen > self._limit:
                        self._fail(SearchProviderError(
                            "SEARCH_PROVIDER_INVALID_RESPONSE", reason="response_size_limit"))
                        raise _ByteLimitExceeded()
                    yield part
        except zlib.error:
            self._fail(SearchProviderError("SEARCH_PROVIDER_INVALID_RESPONSE", reason="invalid_encoding"))
            raise httpx2.DecodingError("invalid compressed response") from None

    async def aclose(self) -> None:
        await self._inner.aclose()


class _BoundedHttpx2Transport(httpx2.AsyncBaseTransport):
    """Bound decoded bytes per response and requests per call; keep the first failure.

    The MCP SDK replaces HTTP errors by generic protocol errors, so the adapter
    reads the original classification from ``error``.
    """

    def __init__(
        self,
        inner: httpx2.AsyncBaseTransport | None = None,
        limit: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._inner = inner or httpx2.AsyncHTTPTransport()
        self._limit = limit
        self._requests = 0
        self.error: SearchProviderError | None = None

    def _fail(self, error: SearchProviderError) -> None:
        if self.error is None:
            self.error = error

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        self._requests += 1
        if self._requests > MAX_MCP_REQUESTS:
            self._fail(SearchProviderError("SEARCH_PROVIDER_INVALID_RESPONSE", reason="request_limit"))
            raise httpx2.RequestError("request limit reached", request=request)
        request.headers["Accept-Encoding"] = "identity"
        try:
            response = await self._inner.handle_async_request(request)
        except httpx2.TimeoutException:
            if request.method == "POST":
                self._fail(SearchProviderError("SEARCH_PROVIDER_TIMEOUT"))
            raise
        if request.method == "POST" and response.status_code >= 400:
            self._fail(classify_http_status(
                response.status_code, retry_after=response.headers.get("Retry-After")))
        encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
        if encoding not in ("", "identity", "gzip", "x-gzip", "deflate"):
            await response.stream.aclose()
            self._fail(SearchProviderError("SEARCH_PROVIDER_INVALID_RESPONSE", reason="unsupported_encoding"))
            raise httpx2.DecodingError("unsupported content encoding", request=request)
        return httpx2.Response(
            status_code=response.status_code,
            # The stream below is already decoded.
            headers=[(k, v) for k, v in response.headers.multi_items()
                     if k.lower() not in ("content-encoding", "content-length")],
            stream=_BoundedByteStream(response.stream, self._limit,
                                      compressed=encoding not in ("", "identity"), fail=self._fail),
            extensions=response.extensions,
        )

    async def aclose(self) -> None:
        await self._inner.aclose()


def _extract_status_from_exc(exc: BaseException) -> tuple[int | None, str | None]:
    pending: list[BaseException] = [exc]
    seen: set[int] = set()
    while pending:
        cur = pending.pop()
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, _ByteLimitExceeded):
            return -1, None
        resp = getattr(cur, "response", None)
        status = getattr(resp, "status_code", None)
        if isinstance(status, int):
            headers = getattr(resp, "headers", None)
            ra = headers.get("Retry-After") if headers else None
            return status, ra
        if isinstance(cur, BaseExceptionGroup):
            pending.extend(cur.exceptions)
        if cur.__cause__ is not None:
            pending.append(cur.__cause__)
        if cur.__context__ is not None:
            pending.append(cur.__context__)
    return None, None


class ParallelKeylessAdapter:
    """Experimental Parallel Keyless MCP adapter (qualified under E6).

    Calls https://mcp.parallel.ai/mcp tool ``web_search`` without Authorization,
    never sends ``session_id`` or ``client_model``, and bounds response size via
    a custom byte-counting httpx2 transport.
    """

    name = "parallel_keyless"

    def __init__(
        self,
        *,
        caps: Capabilities,
        transport: httpx2.AsyncBaseTransport | None = None,
        mcp_caller=None,
    ) -> None:
        self.caps = caps
        self._transport = transport
        self._mcp_caller = mcp_caller

    def __repr__(self) -> str:
        return f"ParallelKeylessAdapter(name={self.name!r})"

    async def _call_mcp(self, arguments: dict[str, Any], timeout: float) -> Any:
        if self._mcp_caller is not None:
            return await self._mcp_caller("web_search", arguments, timeout)
        bounded = _BoundedHttpx2Transport(self._transport, limit=MAX_RESPONSE_BYTES)
        try:
            async with httpx2.AsyncClient(
                transport=bounded,
                trust_env=False,
                follow_redirects=False,
                timeout=timeout,
            ) as http_client:
                # The closing DELETE would run after the attempt timeout, so it is skipped.
                async with streamable_http_client(
                    PARALLEL_MCP_URL, http_client=http_client, terminate_on_close=False
                ) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        return await session.call_tool("web_search", arguments)
        except Exception:
            if bounded.error is not None:
                raise bounded.error from None
            raise

    async def search(self, request: SearchRequest, timeout: float) -> list[dict]:
        query_text = request.query.strip()
        if request.include_domains:
            search_query = f"site:{request.include_domains[0]} {query_text}"
        else:
            search_query = query_text
        arguments = {
            "objective": query_text,
            "search_queries": [search_query],
        }
        try:
            call_resp = await self._call_mcp(arguments, timeout)
        except SearchProviderError:
            raise
        except (TimeoutError, httpx2.TimeoutException):
            raise SearchProviderError("SEARCH_PROVIDER_TIMEOUT") from None
        except Exception as exc:
            status, retry_after = _extract_status_from_exc(exc)
            if status == -1:
                raise SearchProviderError(
                    "SEARCH_PROVIDER_INVALID_RESPONSE", reason="response_size_limit"
                ) from None
            if status is not None:
                raise classify_http_status(status, retry_after=retry_after) from None
            raise SearchProviderError("SEARCH_PROVIDER_UNAVAILABLE", reason="mcp_error") from None

        is_err = bool(getattr(call_resp, "isError", getattr(call_resp, "is_error", False)))
        if is_err:
            # Inspect only known HTTP status codes in text; never return upstream error text.
            texts = [
                getattr(b, "text", "")
                for b in (getattr(call_resp, "content", None) or [])
                if isinstance(getattr(b, "text", None), str)
            ]
            joined = " ".join(texts)
            match = re.search(r"\bHTTP(?: STATUS)?[: =]*(\d{3})\b", joined, re.IGNORECASE)
            if match:
                raise classify_http_status(int(match.group(1)))
            if re.search(r"\brate[ -]?limit|too many requests|429\b", joined, re.IGNORECASE):
                raise SearchProviderError("SEARCH_PROVIDER_RATE_LIMITED", http_status=429)
            raise SearchProviderError("SEARCH_PROVIDER_INVALID_RESPONSE", reason="mcp_tool_error")

        data = getattr(call_resp, "structuredContent", getattr(call_resp, "structured_content", None))
        if not isinstance(data, dict):
            content_blocks = getattr(call_resp, "content", None) or []
            raw_text = None
            for block in content_blocks:
                t = getattr(block, "text", None)
                if isinstance(t, str) and t.strip():
                    raw_text = t
                    break
            if raw_text is None:
                raise SearchProviderError(
                    "SEARCH_PROVIDER_INVALID_RESPONSE", reason="missing_payload"
                )
            if len(raw_text.encode("utf-8")) > MAX_RESPONSE_BYTES:
                raise SearchProviderError(
                    "SEARCH_PROVIDER_INVALID_RESPONSE", reason="response_size_limit"
                )
            try:
                data = json.loads(raw_text)
            except (ValueError, RecursionError):
                raise SearchProviderError(
                    "SEARCH_PROVIDER_INVALID_RESPONSE", reason="invalid_json"
                ) from None

        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise SearchProviderError(
                "SEARCH_PROVIDER_INVALID_RESPONSE", reason="missing_results_list"
            )

        max_results = max(1, min(request.num_results, 20))
        raw_rows = data["results"][:max_results]
        usable: list[dict] = []
        for item in raw_rows:
            if not isinstance(item, dict):
                continue
            excerpts = item.get("excerpts")
            if isinstance(excerpts, list):
                text = "\n\n".join(e for e in excerpts if isinstance(e, str))
            elif isinstance(excerpts, str):
                text = excerpts
            else:
                text = ""
            row = _normalize_row(
                url=item.get("url"),
                title=item.get("title"),
                text=text,
                text_kind="excerpt",
                published_at=item.get("publish_date"),
            )
            if row is not None:
                usable.append(row)

        if raw_rows and not usable:
            raise SearchProviderError(
                "SEARCH_PROVIDER_INVALID_RESPONSE", reason="no_usable_results"
            )
        return usable
