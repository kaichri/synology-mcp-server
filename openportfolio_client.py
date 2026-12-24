"""OpenPortfolio as an optional, authenticated REST upstream (M6).

CK MCP talks to the existing OpenPortfolio REST API (``/api/v1``) over HTTPS with certificate
verification. There is no MCP endpoint inside OpenPortfolio and no database access from here.

Security model:
- Optional service: an unset ``OPENPORTFOLIO_URL`` disables every OpenPortfolio tool without
  touching any other tool or listener.
- OAuth-only: the tools never appear on the unauthenticated LAN listener and additionally require
  an allowlisted operator identity (``OPENPORTFOLIO_OPERATORS``, sha256 ``ck_owner`` digests).
  An empty allowlist keeps the tools disabled (fail-closed).
- Two separate OpenPortfolio API client keys: a read key (``portfolio:read``) for read tools and an
  optional write key (``operations:prepare`` / ``imports:preview`` / ``parqet:sync``). Neither key can
  write to the ledger: every financial or master-data write is only *proposed* here and executes
  after the owner approves the exact payload in the OpenPortfolio UI. ``sync`` only starts
  OpenPortfolio's own Parqet sync; whether that run may apply changes is a setting of the owner there.
- One tool call is one upstream request, except for the explicitly bounded cash-account
  aggregation: no retries, no redirects, shared deadlines and response budgets, tokens never
  logged or echoed.
"""
import asyncio
import base64
import hmac
import json
import logging
import os
import re
import ssl
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx2

from openclaw_models import actor

_log = logging.getLogger("ck.openportfolio")

_TOKEN = re.compile(r"opk_[A-Za-z0-9_-]{43}")
_OWNER = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_REQUEST_ID = re.compile(r"[A-Za-z0-9._:-]{8,128}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_SCOPE = re.compile(r"all|flatex|coinbase|view:[A-Za-z0-9_-]{1,64}")
# OpenPortfolio's sourceType enum. PARQET_SYNTHETIC_EXAMPLE_V0 is the CSV format marker inside the file.
_SOURCE_TYPES = frozenset({"FLATEX_PDF", "PARQET_HISTORICAL_SYNTHETIC"})
PARQET_SYNC = "PARQET_SYNC"
MAX_RESPONSE_BYTES = 2 << 20
MAX_REQUEST_BYTES = 64 << 10
MAX_IMPORT_BYTES = 10 << 20
MAX_CASH_ACCOUNTS = 20
# Parqet sync (OpenPortfolio M7): plain text parts. The part that completes the upload also runs the check.
MAX_SYNC_PART_BYTES = 64 << 10
MAX_SYNC_PARTS = 100
SYNC_TIMEOUT_SECONDS = 60.0
IMPORT_ROW_STATUSES = ("READY", "COMMITTED", "SKIPPED", "DUPLICATE_EXACT", "CONFLICT_REVIEW", "UNSUPPORTED_FORMAT",
                       "PARSE_FAILED", "VALIDATION_FAILED")
# OpenPortfolio rolled the write back before answering with one of these codes; a structured 429 (rate limit,
# quota, busy) is refused before any effect. Every other 5xx on a write, above all one from the reverse proxy, proves nothing.
_NOT_APPLIED = frozenset({"IMPORT_PREVIEW_TIMEOUT", "SYNC_PREVIEW_TIMEOUT"})

# Must match OpenPortfolio's closed operation registry (internal/api/operations_http.go).
OPERATION_KINDS = (
    "account.create", "portfolio.create", "portfolio.update", "instrument.create",
    "credit_facility.create", "credit_facility.assign_collateral", "lending_factor.upsert", "credit_rate.upsert",
    "activity.create", "activity.revise", "transfer.create", "transfer.revise", "import.commit",
    "parqet_sync.commit",
)
OPERATION_STATUSES = ("PENDING", "EXECUTING", "SUCCEEDED", "FAILED", "REJECTED", "CANCELLED", "EXPIRED",
                      "OUTCOME_UNKNOWN")

_transport = None  # test hook: an httpx2 transport (e.g. MockTransport)


class Fault(Exception):
    def __init__(self, code, **details):
        super().__init__(code)
        self.code = code
        self.details = details


def check(ok, code, **details):
    if not ok:
        raise Fault(code, **details)


@dataclass(frozen=True)
class Config:
    base_url: str
    read_token: str
    write_token: str | None
    timeout: float
    ca_file: str | None


class _ResponseBudget:
    """Shared raw-response budget for a bounded multi-request read operation."""

    def __init__(self):
        self.remaining = MAX_RESPONSE_BYTES


def _secret(path):
    file = Path(path)
    try:
        check(not file.is_symlink() and file.is_file(), "SECRET_MODE")
        # NTFS carries no POSIX permission bits; the deployed container always runs on Linux.
        check(os.name == "nt" or file.stat().st_mode & 0o077 == 0, "SECRET_MODE")
        value = file.read_text(encoding="utf-8").strip()
    except Fault:
        raise
    except (OSError, UnicodeError):
        raise Fault("SECRET_MODE") from None
    check(_TOKEN.fullmatch(value), "SECRET_FORMAT")
    return value


def _operators():
    raw = os.environ.get("OPENPORTFOLIO_OPERATORS", "").strip()
    if not raw:
        return set()
    entries = [item.strip().lower() for item in raw.split(",") if item.strip()]
    check(entries and all(_OWNER.fullmatch(item) for item in entries), "CONFIG")
    return set(entries)


def _base_url(url):
    # HTTPS only: the existing reverse proxy terminates TLS; verification is never disabled.
    # Reject query/fragment/trailing delimiters explicitly: urlsplit reports an empty query for
    # "https://host?" and an empty fragment for "https://host#", which would corrupt the API path.
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f for ch in url) or "?" in url or "#" in url:
        raise Fault("CONFIG")
    try:
        parts = urlsplit(url)
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        raise Fault("CONFIG") from None
    check(parts.scheme == "https" and hostname and "@" not in parts.netloc
          and not parts.username and not parts.password and parts.path in ("", "/")
          and (port is None or 1 <= port <= 65535), "CONFIG")
    return url.rstrip("/")


def from_env():
    url = os.environ.get("OPENPORTFOLIO_URL", "").strip()
    if not url:
        return None
    base_url = _base_url(url)
    read_file = os.environ.get("OPENPORTFOLIO_READ_TOKEN_FILE", "").strip()
    check(read_file, "CONFIG")
    write_file = os.environ.get("OPENPORTFOLIO_WRITE_TOKEN_FILE", "").strip()
    raw_timeout = os.environ.get("OPENPORTFOLIO_TIMEOUT_SECONDS", "").strip() or "15"
    try:
        timeout = int(raw_timeout)
    except ValueError:
        raise Fault("CONFIG") from None
    check(1 <= timeout <= 60, "CONFIG")
    ca_file = os.environ.get("OPENPORTFOLIO_CA_FILE", "").strip() or None
    if ca_file:
        check(Path(ca_file).is_file(), "CONFIG")
    read_token = _secret(read_file)
    write_token = _secret(write_file) if write_file else None
    check(write_token is None or not hmac.compare_digest(read_token, write_token), "CONFIG")
    return Config(base_url, read_token, write_token, float(timeout), ca_file)


def is_operator(owner):
    """Whether this identity may use the configured integration. Used for listings, never raises."""
    try:
        return from_env() is not None and owner in _operators()
    except Fault:
        return False


def _authorize():
    """Returns the configuration after checking the OAuth identity against the operator allowlist."""
    owner = actor.get()
    check(owner, "OAUTH")
    operators = _operators()
    config = from_env()
    if config is None or not operators:
        raise Fault("NOT_CONFIGURED")
    check(any(hmac.compare_digest(owner, item) for item in operators), "FORBIDDEN")
    return config


def _verify(config):
    # Default trust store, or an operator-provided CA bundle. Never verify=False.
    if config.ca_file:
        try:
            return ssl.create_default_context(cafile=config.ca_file)
        except (OSError, ValueError):
            # Never echo the path or the parser/SSL text; invalid configuration fails closed.
            raise Fault("CONFIG") from None
    return True


async def _request(method, path, *, write=False, params=None, json_body=None, files=None, data=None,
                   config=None, response_budget=None, minimum_timeout=0.0):
    config = config or _authorize()
    if response_budget is not None:
        check(response_budget.remaining > 0, "RESPONSE_TOO_LARGE")
    token = config.read_token
    if write:
        check(config.write_token, "WRITE_NOT_CONFIGURED")
        token = config.write_token
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    timeout = httpx2.Timeout(max(config.timeout, minimum_timeout))
    kwargs = {"headers": headers, "timeout": timeout, "trust_env": False, "follow_redirects": False,
              "verify": _verify(config)}
    if _transport is not None:
        kwargs["transport"] = _transport
    clean = {k: v for k, v in (params or {}).items() if v is not None and v != ""}
    # Proposals, cancellations and previews change state; simulations and status reads do not.
    mutating = write and method != "GET"
    dispatched = {"dispatch": "possibly_sent"} if mutating else {}
    try:
        async with httpx2.AsyncClient(**kwargs) as client:
            async with client.stream(method, config.base_url + path, params=clean, json=json_body,
                                     files=files, data=data) as response:
                chunks, size = [], 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if response_budget is not None:
                        response_budget.remaining -= len(chunk)
                        check(response_budget.remaining >= 0, "RESPONSE_TOO_LARGE", status=response.status_code)
                    check(size <= MAX_RESPONSE_BYTES, "RESPONSE_TOO_LARGE", status=response.status_code,
                          **dispatched)
                    chunks.append(chunk)
                status = response.status_code
                retry_after = response.headers.get("retry-after", "")
                body = b"".join(chunks)
    except Fault:
        raise
    except httpx2.TimeoutException:
        raise Fault("TIMEOUT", dispatch="possibly_sent" if mutating else "unknown") from None
    except Exception as exc:  # connection/TLS errors: class name only, never endpoint or token
        raise Fault("UNAVAILABLE", cause=type(exc).__name__, dispatch="possibly_sent" if mutating else "unknown") from None
    check(token not in body.decode("utf-8", "replace"), "REDACTED", **dispatched)
    if 300 <= status < 400:
        raise Fault("REDIRECT_REFUSED", status=status)
    try:
        payload = json.loads(body) if body else None
    except ValueError:
        if status < 400:
            raise Fault("RESPONSE", status=status, **dispatched) from None
        payload = None  # e.g. an HTML error page of the reverse proxy
    if status >= 400:
        problem = payload if isinstance(payload, dict) else {}
        upstream_code = str(problem.get("code", ""))[:80]
        details = {"status": status, "upstream_code": upstream_code, "detail": str(problem.get("detail", ""))[:300],
                   "request_id": str(problem.get("requestId", ""))[:64],
                   "retryable": status in (429, 502, 503, 504)}
        if mutating:
            refused = bool(upstream_code) and (status == 429 or upstream_code in _NOT_APPLIED)
            details["retryable"] = refused
            if not refused and (status >= 500 or status == 408 or not upstream_code):
                details.update(dispatched)
        if status in (429, 503) and re.fullmatch(r"\d{1,6}", retry_after):
            details["retry_after_seconds"] = int(retry_after)
        raise Fault("UPSTREAM", **details)
    return payload


def _scope(value):
    check(isinstance(value, str) and _SCOPE.fullmatch(value), "ARGUMENT", field="scope")
    return value


def _date(value, field):
    if value in (None, ""):
        return None
    check(isinstance(value, str) and _DATE.fullmatch(value), "ARGUMENT", field=field, format="YYYY-MM-DD")
    return value


def _ident(value, field, required=False):
    if value in (None, ""):
        check(not required, "ARGUMENT", field=field, reason="required")
        return None
    check(isinstance(value, str) and _ID.fullmatch(value), "ARGUMENT", field=field)
    return value


def _page(limit, offset, maximum=200):
    check(isinstance(limit, int) and not isinstance(limit, bool) and 1 <= limit <= maximum, "ARGUMENT",
          field="limit", minimum=1, maximum=maximum)
    check(isinstance(offset, int) and not isinstance(offset, bool) and 0 <= offset <= 1_000_000, "ARGUMENT",
          field="offset")
    return limit, offset


def _choice(value, allowed, field):
    check(value in allowed, "ARGUMENT", field=field, allowed=list(allowed))
    return value


def _id_path(value):
    return quote(value, safe="")


# ----------------------------------------------------------------------------- read tools


async def overview(scope, as_of, facility_id):
    return {"data": await _request("GET", "/api/v1/summary", params={
        "scope": _scope(scope), "asOf": _date(as_of, "as_of"), "facilityId": _ident(facility_id, "facility_id")})}


MASTER_VIEWS = {"portfolios": "/api/v1/portfolios", "accounts": "/api/v1/accounts",
                "instruments": "/api/v1/instruments", "credit_facilities": "/api/v1/credit-facilities",
                "views": "/api/v1/views"}


async def master_data(view, item_id):
    _choice(view, tuple(MASTER_VIEWS), "view")
    item_id = _ident(item_id, "item_id")
    if item_id:
        check(view == "credit_facilities", "ARGUMENT", field="item_id", reason="only for credit_facilities")
        return {"data": await _request("GET", "/api/v1/credit-facilities/" + _id_path(item_id))}
    return {"data": await _request("GET", MASTER_VIEWS[view])}


async def positions(scope, as_of, instrument_id, limit, offset):
    instrument_id = _ident(instrument_id, "instrument_id")
    params = {"scope": _scope(scope), "asOf": _date(as_of, "as_of")}
    if instrument_id:
        limit, offset = _page(limit, offset)
        params.update(limit=limit, offset=offset)
        return {"data": await _request("GET", "/api/v1/positions/" + _id_path(instrument_id), params=params)}
    return {"data": await _request("GET", "/api/v1/positions", params=params)}


async def transactions(activity_id, scope, account_id, instrument_id, from_date, to_date, limit, offset):
    activity_id = _ident(activity_id, "activity_id")
    if activity_id:
        return {"data": await _request("GET", "/api/v1/activities/" + _id_path(activity_id))}
    limit, offset = _page(limit, offset)
    return {"data": await _request("GET", "/api/v1/activities", params={
        "scope": _scope(scope), "accountId": _ident(account_id, "account_id"),
        "instrumentId": _ident(instrument_id, "instrument_id"), "from": _date(from_date, "from_date"),
        "to": _date(to_date, "to_date"), "limit": limit, "offset": offset})}


async def performance(view, scope, as_of, from_date, to_date, account_id=None):
    _choice(view, ("performance", "allocation", "costs"), "view")
    account_id = _ident(account_id, "account_id")
    if view == "performance":
        check(account_id is None, "ARGUMENT", field="account_id", reason="only for view=costs")
        check(as_of in (None, ""), "ARGUMENT", field="as_of", reason="not supported for view=performance")
        params = {"scope": _scope(scope), "from": _date(from_date, "from_date"), "to": _date(to_date, "to_date")}
        return {"data": await _request("GET", "/api/v1/performance", params=params)}
    if view == "allocation":
        check(account_id is None, "ARGUMENT", field="account_id", reason="only for view=costs")
        check(from_date in (None, ""), "ARGUMENT", field="from_date", reason="not supported for view=allocation")
        check(to_date in (None, ""), "ARGUMENT", field="to_date", reason="not supported for view=allocation")
        return {"data": await _request("GET", "/api/v1/allocation", params={"scope": _scope(scope),
                                                                             "asOf": _date(as_of, "as_of")})}
    # OpenPortfolio /api/v1/costs supports only the optional accountId filter; it has no scope
    # or date filter and returns totalFeesEur, totalTaxesEur and netCashDeltaEur. Reject unsupported
    # filters instead of silently returning global values as if they were filtered.
    check(scope == "all", "ARGUMENT", field="scope", reason="only scope=all is supported for view=costs")
    check(as_of in (None, ""), "ARGUMENT", field="as_of", reason="not supported for view=costs")
    check(from_date in (None, ""), "ARGUMENT", field="from_date", reason="not supported for view=costs")
    check(to_date in (None, ""), "ARGUMENT", field="to_date", reason="not supported for view=costs")
    return {"data": await _request("GET", "/api/v1/costs", params={"accountId": account_id})}


async def income(scope, as_of):
    return {"data": await _request("GET", "/api/v1/income", params={"scope": _scope(scope),
                                                                     "asOf": _date(as_of, "as_of")})}


async def cash(account_id):
    account_id = _ident(account_id, "account_id")
    if account_id:
        balance = await _request("GET", "/api/v1/accounts/" + _id_path(account_id) + "/balance")
        return {"data": {"items": [{"accountId": account_id, "balance": balance}]}}
    # Keep the aggregate operation inside one deadline and one raw-response budget.
    # Each individual request still has its own configured timeout and hard response cap.
    config = _authorize()
    budget = _ResponseBudget()
    try:
        async with asyncio.timeout(config.timeout):
            accounts = await _request("GET", "/api/v1/accounts", response_budget=budget)
            check(isinstance(accounts, dict) and "items" in accounts, "RESPONSE")
            items = accounts.get("items")
            # The Go API serialises a nil slice as null; a fresh OpenPortfolio has no accounts.
            if items is None:
                items = []
            check(isinstance(items, list), "RESPONSE")
            cash_accounts = [a for a in items if isinstance(a, dict) and a.get("accountType") == "CASH"]
            out = []
            for account in cash_accounts[:MAX_CASH_ACCOUNTS]:
                acc_id = account.get("id")
                if not isinstance(acc_id, str) or not _ID.fullmatch(acc_id):
                    continue
                balance = await _request("GET", "/api/v1/accounts/" + _id_path(acc_id) + "/balance",
                                         response_budget=budget)
                out.append({"accountId": acc_id, "name": account.get("name"), "provider": account.get("provider"),
                            "currency": account.get("currency"), "balance": balance})
            return {"data": {"items": out, "truncated": len(cash_accounts) > MAX_CASH_ACCOUNTS}}
    except TimeoutError:
        raise Fault("TIMEOUT", dispatch="unknown") from None


CREDIT_VIEWS = {"overview": "/api/v1/credit", "risk": "/api/v1/credit/risk", "history": "/api/v1/credit/history",
                "rates": "/api/v1/credit/rates", "reported": "/api/v1/credit/reported-snapshots",
                "scenarios": "/api/v1/credit/scenarios"}


async def credit(view, scope, as_of, facility_id, from_date, to_date):
    _choice(view, tuple(CREDIT_VIEWS), "view")
    params = {"facilityId": _ident(facility_id, "facility_id")}
    if view in ("overview",):
        params.update(scope=_scope(scope), asOf=_date(as_of, "as_of"))
    elif view == "risk":
        params.update(asOf=_date(as_of, "as_of"))
    elif view == "history":
        params.update({"from": _date(from_date, "from_date"), "to": _date(to_date, "to_date")})
    return {"data": await _request("GET", CREDIT_VIEWS[view], params=params)}


async def collateral(view, as_of, facility_id):
    _choice(view, ("collateral", "lending_factors"), "view")
    if view == "lending_factors":
        return {"data": await _request("GET", "/api/v1/credit/lending-factors")}
    return {"data": await _request("GET", "/api/v1/credit/collateral", params={
        "asOf": _date(as_of, "as_of"), "facilityId": _ident(facility_id, "facility_id")})}


async def credit_simulation(kind, request):
    _choice(kind, ("stress", "trade"), "kind")
    check(isinstance(request, dict), "ARGUMENT", field="request")
    raw = json.dumps(request)
    check(len(raw.encode()) <= MAX_REQUEST_BYTES, "ARGUMENT", field="request", maximum_bytes=MAX_REQUEST_BYTES)
    path = "/api/v1/credit/stress" if kind == "stress" else "/api/v1/credit/simulate-trade"
    # Read-only simulation endpoints (no database mutation in OpenPortfolio, M4 contract).
    return {"data": await _request("POST", path, json_body=request), "simulation": True}


async def imports(view, batch_id, status=None, limit=50, offset=0):
    _choice(view, ("batches", "batch", "migration_plan", "sync_status", "parqet_sync"), "view")
    check(not status or view == "batch", "ARGUMENT", field="status", reason="only for view=batch")
    if view in ("batches", "batch"):
        limit, offset = _page(limit, offset, 200 if view == "batch" else 100)
        params = {"limit": limit, "offset": offset}
        if view == "batches":
            return {"data": await _request("GET", "/api/v1/imports", params=params)}
        if status:
            params["status"] = _choice(status, IMPORT_ROW_STATUSES, "status")
        return {"data": await _request("GET", "/api/v1/imports/" + _id_path(_ident(batch_id, "batch_id", True)),
                                       params=params)}
    if view == "parqet_sync":
        run_id = _ident(batch_id, "batch_id")
        if run_id:
            return {"data": await _request("GET", "/api/v1/parqet-sync/" + _id_path(run_id))}
        limit, offset = _page(limit, offset, 100)
        return {"data": await _request("GET", "/api/v1/parqet-sync", params={"limit": limit, "offset": offset})}
    path = {"migration_plan": "/api/v1/imports/migration/plan", "sync_status": "/api/v1/integrations/coinbase"}[view]
    return {"data": await _request("GET", path)}


async def operations(operation_id, status, limit, offset):
    operation_id = _ident(operation_id, "operation_id")
    if operation_id:
        return {"data": await _request("GET", "/api/v1/operations/" + _id_path(operation_id), write=True)}
    limit, offset = _page(limit, offset)
    if status:
        _choice(status, OPERATION_STATUSES, "status")
    return {"data": await _request("GET", "/api/v1/operations", write=True,
                                   params={"status": status, "limit": limit, "offset": offset})}


# ----------------------------------------------------------------------------- proposals (mcp:write)


def _approval_for(op):
    status = op.get("status") if isinstance(op, dict) else None
    if status == "PENDING":
        return {
            "required": True,
            "where": "OpenPortfolio UI → Freigaben" + (" (" + op["approvalPath"] + ")" if isinstance(op, dict)
                                                      and isinstance(op.get("approvalPath"), str) else ""),
            "note": "Nothing was booked. Only the owner can approve this exact payload in OpenPortfolio; "
                    "then check the status with openportfolio_operations.",
        }
    if status == "EXECUTING":
        return {"required": False, "status": status,
                "note": "This operation is currently executing; wait for a terminal status with "
                        "openportfolio_operations. Do not approve or resend it."}
    if status == "SUCCEEDED":
        return {"required": False, "status": status,
                "note": "This operation already SUCCEEDED; no approval is needed. The reused request_id "
                        "returned the existing operation."}
    if status == "OUTCOME_UNKNOWN":
        return {"required": False, "status": status,
                "note": "The outcome is unknown; do not resend blindly. Check the ledger and "
                        "openportfolio_operations (operation_id or listed requestId) for this operation."}
    if status in ("FAILED", "REJECTED", "CANCELLED", "EXPIRED"):
        return {"required": False, "status": status,
                "note": f"This operation is already finished with status {status}; it cannot be approved "
                        "again. Use a fresh request_id only for a new intended write."}
    return {"required": False, "status": status or "UNKNOWN",
            "note": "Check the operation status with openportfolio_operations; do not resend blindly."}


async def operation_prepare(kind, request_id, body, target_id, expected_version):
    _choice(kind, OPERATION_KINDS, "kind")
    check(isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id), "ARGUMENT", field="request_id",
          pattern="[A-Za-z0-9._:-]{8,128}")
    check(isinstance(body, dict), "ARGUMENT", field="body")
    proposal = {"kind": kind, "requestId": request_id, "body": body}
    target_id = _ident(target_id, "target_id")
    if target_id:
        proposal["targetId"] = target_id
    if expected_version is not None:
        check(isinstance(expected_version, int) and not isinstance(expected_version, bool) and expected_version >= 0,
              "ARGUMENT", field="expected_version")
        proposal["expectedVersion"] = expected_version
    check(len(json.dumps(proposal).encode()) <= MAX_REQUEST_BYTES, "ARGUMENT", field="body",
          maximum_bytes=MAX_REQUEST_BYTES)
    owner = actor.get() or ""
    _log.warning("openportfolio proposal kind=%s actor=%s", kind, owner[:12])
    op = await _request("POST", "/api/v1/operations", write=True, json_body=proposal)
    return {"data": op, "approval": _approval_for(op)}


async def operation_cancel(operation_id):
    operation_id = _ident(operation_id, "operation_id", True)
    return {"data": await _request("POST", "/api/v1/operations/" + _id_path(operation_id) + "/cancel", write=True)}


async def _parqet_sync_part(content, content_sha256, part, parts):
    """Forwards one unchanged text part; OpenPortfolio assembles, verifies and previews the whole."""
    check(isinstance(content, str) and 0 < len(content.encode("utf-8", "replace")) <= MAX_SYNC_PART_BYTES, "ARGUMENT",
          field="content", maximum_bytes=MAX_SYNC_PART_BYTES)
    check(isinstance(content_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", content_sha256), "ARGUMENT",
          field="content_sha256", reason="SHA-256 of the complete content, not of the part")
    for field, value, maximum in (("parts", parts, MAX_SYNC_PARTS), ("part", part, parts)):
        check(isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= maximum, "ARGUMENT",
              field=field, minimum=1, maximum=MAX_SYNC_PARTS)
    run = await _request("POST", "/api/v1/parqet-sync/parts", write=True, minimum_timeout=SYNC_TIMEOUT_SECONDS,
                         json_body={"contentSha256": content_sha256, "part": part, "parts": parts, "content": content})
    status = run.get("status") if isinstance(run, dict) else None
    steps = {
        "UPLOADING": "Upload the missingParts with the same content_sha256 and parts.",
        "READY": "Nothing is booked yet. Report counts, warnings and reconciliation, then propose kind=parqet_sync.commit "
                 "with target_id=<id> and body {planSha256}; the owner must approve it in OpenPortfolio.",
        "UNCHANGED": "Parqet and OpenPortfolio agree. Nothing to approve.",
        "BLOCKED": "Nothing can be applied. Report the blockers; never work around them.",
        "COMMITTED": "This content was already applied.",
    }
    return {"data": run, "next": steps.get(status, "Check openportfolio_imports view=parqet_sync.")}


async def import_preview(source_type, target_account_id, filename, content_base64, cash_account_id, cutover_date,
                         content=None, content_sha256=None, part=None, parts=None):
    _choice(source_type, (*sorted(_SOURCE_TYPES), PARQET_SYNC), "source_type")
    if source_type == PARQET_SYNC:
        for field, value in (("target_account_id", target_account_id), ("filename", filename),
                             ("content_base64", content_base64), ("cash_account_id", cash_account_id),
                             ("cutover_date", cutover_date)):
            check(value in (None, ""), "ARGUMENT", field=field, reason="not used for PARQET_SYNC")
        return await _parqet_sync_part(content, content_sha256, part, parts)
    for field, value in (("content", content), ("content_sha256", content_sha256), ("part", part), ("parts", parts)):
        check(value is None, "ARGUMENT", field=field, reason="only for PARQET_SYNC")
    target_account_id = _ident(target_account_id, "target_account_id", True)
    cash_account_id = _ident(cash_account_id, "cash_account_id")
    cutover_date = _date(cutover_date, "cutover_date")
    check(isinstance(filename, str) and re.fullmatch(r"[A-Za-z0-9._ -]{1,128}", filename or ""), "ARGUMENT",
          field="filename")
    check(isinstance(content_base64, str) and len(content_base64) <= (MAX_IMPORT_BYTES * 4) // 3 + 4, "ARGUMENT",
          field="content_base64", maximum_bytes=MAX_IMPORT_BYTES)
    try:
        content = base64.b64decode(content_base64, validate=True)
    except ValueError:
        raise Fault("ARGUMENT", field="content_base64", reason="invalid base64") from None
    check(0 < len(content) <= MAX_IMPORT_BYTES, "ARGUMENT", field="content_base64", maximum_bytes=MAX_IMPORT_BYTES)
    data = {"sourceType": source_type, "targetAccountId": target_account_id}
    if cash_account_id:
        data["cashAccountId"] = cash_account_id
    if cutover_date:
        data["cutoverDate"] = cutover_date
    content_type = "application/pdf" if source_type == "FLATEX_PDF" else "text/csv"
    batch = await _request("POST", "/api/v1/imports", write=True, data=data,
                           files={"file": (filename, content, content_type)})
    return {"data": batch, "next": "Preview only — the ledger is unchanged. This is a summary; read the rows page by "
                                   "page with openportfolio_imports (view=batch, batch_id, optional status such as "
                                   "CONFLICT_REVIEW). Every conflict needs a resolution. To book it, propose kind=import.commit "
                                   "with target_id=<batch id> and body {expectedVersion: <batch version>, "
                                   "resolutions?}; the owner must approve it in OpenPortfolio."}


_SYNC_NEXT = {
    "PENDING_APPROVAL": "Nothing was applied. The owner reviews and confirms the changes in OpenPortfolio (Integrationen).",
    "BLOCKED": "Nothing was applied: the data did not pass OpenPortfolio's checks. Read the blockers with "
               "openportfolio_imports view=parqet_sync, batch_id=<runId>.",
    "FAILED": "Report error.code and error.message. Do not repeat the call in a loop.",
    "SKIPPED": "An open preview of the owner comes first. Do not repeat the call in a loop.",
}
_SYNC_RUNNING = ("A sync is running; no second one was started. Read automation.lastResult with openportfolio_imports "
                 "view=parqet_sync instead of calling openportfolio_sync again.")
_SYNC_REFUSED = {
    "PARQET_EXTERNAL_SYNC_DISABLED": "External sync triggers are switched off. Only the owner can switch them on in "
                                     "OpenPortfolio (Integrationen).",
    "INSUFFICIENT_SCOPE": "The OpenPortfolio write key has no parqet:sync scope. The operator must rotate the "
                          "ck-mcp-write key.",
}


async def sync():
    try:
        result = await _request("POST", "/api/v1/integrations/parqet/trigger", write=True, json_body={},
                                minimum_timeout=SYNC_TIMEOUT_SECONDS)
    except Fault as fault:
        hint = _SYNC_REFUSED.get(fault.details.get("upstream_code"))
        if hint:
            fault.details["detail"] = hint
        raise
    check(isinstance(result, dict) and isinstance(result.get("status"), str), "RESPONSE", dispatch="possibly_sent")
    status = result["status"]
    hint = _SYNC_RUNNING if status in ("RUNNING", "ALREADY_RUNNING") else _SYNC_NEXT.get(status)
    return {"data": result, **({"next": hint} if hint else {})}


_UNCLEAR_HINTS = {
    "sync": (
        "No usable answer from OpenPortfolio. The sync may be running or finished: read automation.running and "
        "automation.lastResult with openportfolio_imports view=parqet_sync before calling again."
    ),
    "operation_prepare": (
        "No usable answer from OpenPortfolio. A proposal may exist: list openportfolio_operations and match "
        "the same requestId before resending (there is no request_id filter); repeating the same requestId "
        "with an identical body is idempotent. Do not assume the write failed."
    ),
    "operation_cancel": (
        "No usable answer from OpenPortfolio. The cancellation may or may not have been applied: check "
        "openportfolio_operations with the operation_id before retrying. Do not assume the write failed."
    ),
    "import_preview": (
        "No usable answer from OpenPortfolio. An import preview batch may exist: check openportfolio_imports "
        "(view=batches) before uploading again. The preview never changes the ledger; do not assume the "
        "upload failed. A PARQET_SYNC part can simply be sent again unchanged."
    ),
}


async def dispatch(operation, *args):
    try:
        return {"ok": True, **(await operation(*args))}
    except Fault as fault:
        error = {"code": fault.code, **fault.details}
        if fault.code == "NOT_CONFIGURED":
            error["detail"] = ("OpenPortfolio is not configured for this CK MCP instance (OPENPORTFOLIO_URL, "
                               "OPENPORTFOLIO_READ_TOKEN_FILE, OPENPORTFOLIO_OPERATORS).")
        elif fault.code == "WRITE_NOT_CONFIGURED":
            error["detail"] = "Proposals and syncs need OPENPORTFOLIO_WRITE_TOKEN_FILE with a separate write-scoped key."
        elif fault.code == "FORBIDDEN":
            error["detail"] = "This OAuth identity is not an allowlisted OpenPortfolio operator."
        elif fault.details.get("dispatch") == "possibly_sent":
            # Timeouts, lost connections, gateway errors and unreadable answers: never "failed", always check.
            error["next"] = "CHECK_STATUS"
            if error.get("detail"):
                error["upstream_detail"] = error["detail"]
            error["detail"] = _UNCLEAR_HINTS.get(getattr(operation, "__name__", ""), (
                "No usable answer from OpenPortfolio. A write may have been received: check the matching "
                "status tool (openportfolio_operations or openportfolio_imports) before resending. Do not "
                "assume the write failed."
            ))
        return {"ok": False, "error": error}
