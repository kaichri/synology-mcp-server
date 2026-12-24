"""OpenPortfolio REST integration (M6): configuration, authorization, transport limits and tool exposure.

Synthetic tokens and synthetic data only; the upstream is an in-process httpx2 MockTransport.
"""
import asyncio
import base64
import hashlib
import json
import os
import re
import ssl

import httpx2
import pytest

import listeners
import openportfolio_client as op
import server
from openclaw_models import actor
from test_oauth import (  # noqa: F401 (fixtures)
    CLIENT, META, REDIRECT, apps, authorize, config, exchange, password_hash, rpc_response, tokens, tools_list,
)

ACTOR = hashlib.sha256(b"synthetic-owner").hexdigest()
OTHER = hashlib.sha256(b"someone-else").hexdigest()
OWNER_A = hashlib.sha256(json.dumps(["owner", CLIENT]).encode()).hexdigest()
OTHER_CLIENT = "https://chatgpt.com/oauth/other/client.json"
OTHER_REDIRECT = "https://chatgpt.com/connector/oauth/other"
READ_TOKEN = "opk_" + "R" * 43
WRITE_TOKEN = "opk_" + "W" * 43
BASE = "https://openportfolio.example.test"


def secret(tmp_path, name, value, mode=0o600):
    path = tmp_path / name
    path.write_text(value + "\n", encoding="utf-8")
    os.chmod(path, mode)
    return str(path)


class Upstream:
    def __init__(self, responder=None):
        self.requests = []
        self.responder = responder or (lambda request: httpx2.Response(200, json={"ok": True}))

    def __call__(self, request):
        self.requests.append(request)
        return self.responder(request)


@pytest.fixture
def wired(monkeypatch, tmp_path):
    monkeypatch.setenv("OPENPORTFOLIO_URL", BASE)
    monkeypatch.setenv("OPENPORTFOLIO_READ_TOKEN_FILE", secret(tmp_path, "read.token", READ_TOKEN))
    monkeypatch.setenv("OPENPORTFOLIO_WRITE_TOKEN_FILE", secret(tmp_path, "write.token", WRITE_TOKEN))
    monkeypatch.setenv("OPENPORTFOLIO_OPERATORS", ACTOR)
    monkeypatch.delenv("OPENPORTFOLIO_CA_FILE", raising=False)
    monkeypatch.delenv("OPENPORTFOLIO_TIMEOUT_SECONDS", raising=False)
    upstream = Upstream()
    monkeypatch.setattr(op, "_transport", httpx2.MockTransport(upstream))
    marker = actor.set(ACTOR)
    yield upstream
    actor.reset(marker)


def run(operation, *args):
    return asyncio.run(op.dispatch(operation, *args))


def test_read_tool_uses_read_key_and_existing_rest_endpoint(wired):
    wired.responder = lambda r: httpx2.Response(200, json={"netEur": "1234.56", "scope": "all"})
    result = run(op.overview, "all", "2026-12-20", None)
    assert result == {"ok": True, "data": {"netEur": "1234.56", "scope": "all"}}
    (request,) = wired.requests
    assert request.method == "GET" and request.url.path == "/api/v1/summary"
    assert dict(request.url.params) == {"scope": "all", "asOf": "2026-12-20"}
    assert request.headers["authorization"] == "Bearer " + READ_TOKEN


def test_proposals_use_the_separate_write_key_and_never_book(wired):
    wired.responder = lambda r: httpx2.Response(201, json={"id": "op_1", "status": "PENDING",
                                                            "approvalPath": "/approvals?operation=op_1"})
    body = {"eventType": "DEPOSIT", "tradeDate": "2026-12-01", "primaryAccountId": "acc1", "sourceType": "MANUAL",
            "legs": [{"accountId": "acc1", "legRole": "CASH", "amount": "10.00", "currency": "EUR"}]}
    result = run(op.operation_prepare, "activity.create", "chat-2026-12-21-01", body, None, None)
    assert result["ok"] and result["data"]["status"] == "PENDING" and result["approval"]["required"] is True
    (request,) = wired.requests
    assert request.method == "POST" and request.url.path == "/api/v1/operations"
    assert request.headers["authorization"] == "Bearer " + WRITE_TOKEN
    sent = json.loads(request.content)
    assert sent == {"kind": "activity.create", "requestId": "chat-2026-12-21-01", "body": body}
    # The operations status tool also needs the write key (operations:prepare scope upstream).
    run(op.operations, "op_1", None, 20, 0)
    assert wired.requests[-1].url.path == "/api/v1/operations/op_1"
    assert wired.requests[-1].headers["authorization"] == "Bearer " + WRITE_TOKEN


def test_write_tools_require_a_provisioned_write_key(wired, monkeypatch):
    monkeypatch.delenv("OPENPORTFOLIO_WRITE_TOKEN_FILE")
    result = run(op.operation_cancel, "op_1")
    assert result == {"ok": False, "error": {"code": "WRITE_NOT_CONFIGURED", "detail": result["error"]["detail"]}}
    assert wired.requests == []
    assert run(op.overview, "all", None, None)["ok"]


@pytest.mark.parametrize("identity, env, code", [
    (None, {}, "OAUTH"),
    (OTHER, {}, "FORBIDDEN"),
    (ACTOR, {"OPENPORTFOLIO_OPERATORS": ""}, "NOT_CONFIGURED"),
    (ACTOR, {"OPENPORTFOLIO_OPERATORS": "not-a-digest"}, "CONFIG"),
    (ACTOR, {"OPENPORTFOLIO_URL": ""}, "NOT_CONFIGURED"),
    (ACTOR, {"OPENPORTFOLIO_URL": "http://openportfolio.example.test"}, "CONFIG"),
    (ACTOR, {"OPENPORTFOLIO_URL": BASE + "/api"}, "CONFIG"),
    (ACTOR, {"OPENPORTFOLIO_URL": "https://user:pw@openportfolio.example.test"}, "CONFIG"),
    (ACTOR, {"OPENPORTFOLIO_TIMEOUT_SECONDS": "600"}, "CONFIG"),
])
def test_refusals_happen_before_any_request(wired, monkeypatch, identity, env, code):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    marker = actor.set(identity)
    try:
        result = run(op.overview, "all", None, None)
    finally:
        actor.reset(marker)
    assert result["ok"] is False and result["error"]["code"] == code
    assert wired.requests == []


def test_secret_files_are_validated(wired, monkeypatch, tmp_path):
    monkeypatch.setenv("OPENPORTFOLIO_READ_TOKEN_FILE", secret(tmp_path, "open.token", READ_TOKEN, 0o644))
    # NTFS does not carry POSIX permission bits; the deployed Linux container enforces them.
    if os.name != "nt":
        assert run(op.overview, "all", None, None)["error"]["code"] == "SECRET_MODE"
    monkeypatch.setenv("OPENPORTFOLIO_READ_TOKEN_FILE", secret(tmp_path, "legacy.token", "x" * 40))
    assert run(op.overview, "all", None, None)["error"]["code"] == "SECRET_FORMAT"
    monkeypatch.setenv("OPENPORTFOLIO_READ_TOKEN_FILE", secret(tmp_path, "same.token", WRITE_TOKEN))
    assert run(op.overview, "all", None, None)["error"]["code"] == "CONFIG"  # read and write keys must differ
    assert wired.requests == []


@pytest.mark.parametrize("operation, args, field", [
    (op.overview, ("everything", None, None), "scope"),
    (op.overview, ("all", "21.12.2026", None), "as_of"),
    (op.positions, ("all", None, "../../admin", 50, 0), "instrument_id"),
    (op.transactions, (None, "all", None, None, None, None, 500, 0), "limit"),
    (op.transactions, (None, "all", None, None, None, None, True, 0), "limit"),
    (op.master_data, ("users", None), "view"),
    (op.credit, ("delete", "all", None, None, None, None), "view"),
    (op.imports, ("batch", None), "batch_id"),
    (op.performance, ("costs", "flatex", None, None, None, None), "scope"),
    (op.performance, ("costs", "all", "2026-12-20", None, None, None), "as_of"),
    (op.performance, ("costs", "all", None, "2026-01-01", None, None), "from_date"),
    (op.performance, ("costs", "all", None, None, "2026-01-02", None), "to_date"),
    (op.performance, ("performance", "all", "2026-12-20", None, None, None), "as_of"),
    (op.performance, ("performance", "all", None, None, None, "acc1"), "account_id"),
    (op.performance, ("allocation", "all", None, "2026-01-01", None, None), "from_date"),
    (op.performance, ("allocation", "all", None, None, "2026-01-02", None), "to_date"),
    (op.performance, ("allocation", "all", None, None, None, "acc1"), "account_id"),
    (op.operation_prepare, ("ledger.delete_all", "request-0001", {}, None, None), "kind"),
    (op.operation_prepare, ("activity.create", "short", {}, None, None), "request_id"),
    (op.operation_prepare, ("activity.create", "request-0001", [], None, None), "body"),
    (op.operation_prepare, ("portfolio.update", "request-0001", {}, "p1", -1), "expected_version"),
    (op.import_preview, ("SQL", "acc1", "a.csv", "eA==", None, None), "source_type"),
    (op.import_preview, ("FLATEX_PDF", "acc1", "../a.pdf", "eA==", None, None), "filename"),
    (op.import_preview, ("FLATEX_PDF", "acc1", "a.pdf", "not base64!", None, None), "content_base64"),
])
def test_argument_validation_happens_before_any_request(wired, operation, args, field):
    result = run(operation, *args)
    assert result["ok"] is False and result["error"]["code"] == "ARGUMENT" and result["error"]["field"] == field
    assert wired.requests == []


@pytest.mark.parametrize("url", [
    "https://[::1",
    "https://openportfolio.example.test:bad",
    "https://openportfolio.example.test?",
    "https://openportfolio.example.test#",
    "https://openportfolio.example.test:0",
])
def test_invalid_openportfolio_url_is_a_structured_config_error(wired, monkeypatch, url):
    monkeypatch.setenv("OPENPORTFOLIO_URL", url)
    result = run(op.overview, "all", None, None)
    assert result == {"ok": False, "error": {"code": "CONFIG"}}
    assert wired.requests == []
    assert url not in json.dumps(result)


def test_invalid_ca_file_is_a_structured_config_error_without_leaking_values(wired, monkeypatch, tmp_path):
    ca = tmp_path / "malformed-ca.pem"
    ca.write_text("not a certificate\n", encoding="utf-8")
    monkeypatch.setenv("OPENPORTFOLIO_CA_FILE", str(ca))
    result = run(op.overview, "all", None, None)
    assert result == {"ok": False, "error": {"code": "CONFIG"}}
    assert wired.requests == []
    serialized = json.dumps(result)
    assert str(ca) not in serialized and "not a certificate" not in serialized


def test_costs_view_maps_only_the_supported_account_id_filter(wired):
    summary = {"totalFeesEur": "1.00", "totalTaxesEur": "0.00", "netCashDeltaEur": "10.00"}
    wired.responder = lambda r: httpx2.Response(200, json=summary)

    result = run(op.performance, "costs", "all", None, None, None, "acc1")
    assert result == {"ok": True, "data": summary}
    (request,) = wired.requests
    assert request.method == "GET" and request.url.path == "/api/v1/costs"
    assert dict(request.url.params) == {"accountId": "acc1"}
    assert request.headers["authorization"] == "Bearer " + READ_TOKEN

    wired.requests.clear()
    result = run(op.performance, "costs", "all", None, None, None, None)
    assert result == {"ok": True, "data": summary}
    (request,) = wired.requests
    assert request.url.path == "/api/v1/costs" and dict(request.url.params) == {}

    doc = server.openportfolio_performance.__doc__
    assert "account_id" in doc and "total fees" in doc.lower() and "net cash" in doc.lower()
    assert "fees, taxes and interest" not in doc.lower() and "in the date range" not in doc.lower()


def test_performance_and_allocation_keep_their_supported_parameters(wired):
    wired.responder = lambda r: httpx2.Response(200, json={"ok": True})
    run(op.performance, "performance", "flatex", None, "2026-01-01", "2026-02-01", None)
    assert dict(wired.requests[-1].url.params) == {
        "scope": "flatex", "from": "2026-01-01", "to": "2026-02-01",
    }
    run(op.performance, "allocation", "all", "2026-12-20", None, None, None)
    assert dict(wired.requests[-1].url.params) == {"scope": "all", "asOf": "2026-12-20"}


def test_upstream_problems_are_structured_and_not_retried(wired):
    wired.responder = lambda r: httpx2.Response(403, json={
        "code": "INSUFFICIENT_SCOPE", "detail": "missing scope portfolio:read", "requestId": "rid-1", "status": 403})
    error = run(op.income, "all", None)["error"]
    assert error == {"code": "UPSTREAM", "status": 403, "upstream_code": "INSUFFICIENT_SCOPE",
                     "detail": "missing scope portfolio:read", "request_id": "rid-1", "retryable": False}
    wired.responder = lambda r: httpx2.Response(503, text="<html>bad gateway</html>")
    error = run(op.income, "all", None)["error"]
    assert error["code"] == "UPSTREAM" and error["status"] == 503 and error["retryable"] is True
    wired.responder = lambda r: httpx2.Response(302, headers={"Location": "https://evil.example/"})
    assert run(op.income, "all", None)["error"]["code"] == "REDIRECT_REFUSED"
    assert len(wired.requests) == 3  # one request per call, redirects never followed
    wired.responder = lambda r: httpx2.Response(200, text="not json")
    assert run(op.income, "all", None)["error"]["code"] == "RESPONSE"


def test_response_size_and_token_echo_limits(wired):
    wired.responder = lambda r: httpx2.Response(200, content=b'{"x":"' + b"a" * (op.MAX_RESPONSE_BYTES + 10) + b'"}')
    assert run(op.positions, "all", None, None, 50, 0)["error"]["code"] == "RESPONSE_TOO_LARGE"
    wired.responder = lambda r: httpx2.Response(200, json={"echo": READ_TOKEN})
    result = run(op.positions, "all", None, None, 50, 0)
    assert result["error"]["code"] == "REDACTED" and READ_TOKEN not in json.dumps(result)


def test_timeouts_and_connection_errors_report_dispatch_state(wired):
    def timeout(request):
        raise httpx2.ReadTimeout("synthetic", request=request)

    wired.responder = timeout
    assert run(op.overview, "all", None, None)["error"] == {"code": "TIMEOUT", "dispatch": "unknown"}
    error = run(op.operation_prepare, "account.create", "request-0002", {"name": "x"}, None, None)["error"]
    assert error["code"] == "TIMEOUT" and error["dispatch"] == "possibly_sent"
    assert "openportfolio_operations" in error["detail"] and "requestId" in error["detail"]
    assert "with the same request_id" not in error["detail"]

    def refused(request):
        raise httpx2.ConnectError("connect to https://openportfolio.example.test failed", request=request)

    wired.responder = refused
    error = run(op.overview, "all", None, None)["error"]
    assert error == {"code": "UNAVAILABLE", "cause": "ConnectError", "dispatch": "unknown"}
    assert "example.test" not in json.dumps(error)


def _writes():
    content = base64.b64encode(b"format_marker;external_id\n").decode()
    return [
        (op.operation_prepare, ("account.create", "request-0009", {"name": "x"}, None, None), "openportfolio_operations"),
        (op.operation_cancel, ("op_1",), "openportfolio_operations"),
        (op.import_preview, ("PARQET_HISTORICAL_SYNTHETIC", "acc1", "synthetic.csv", content, None, None),
         "openportfolio_imports"),
    ]


@pytest.mark.parametrize("status", [408, 500, 502, 503, 504, 520])
def test_gateway_errors_on_writes_are_unclear_not_retryable(wired, status):
    """S-09: the proxy may answer 502/504 after OpenPortfolio stored the write."""
    wired.responder = lambda r: httpx2.Response(status, text="<html>gateway</html>")
    for operation, args, tool in _writes():
        error = run(operation, *args)["error"]
        assert error["code"] == "UPSTREAM" and error["status"] == status
        assert error["retryable"] is False and error["dispatch"] == "possibly_sent"
        assert error["next"] == "CHECK_STATUS" and tool in error["detail"]
        assert "do not assume" in error["detail"].lower()
    assert len(wired.requests) == 3  # never retried automatically


@pytest.mark.parametrize("status, code, retryable, unclear", [
    (429, "RATE_LIMITED", True, False), (429, "IMPORT_PREVIEW_QUOTA_EXCEEDED", True, False),
    (429, "IMPORT_BUSY", True, False), (503, "IMPORT_PREVIEW_TIMEOUT", True, False),
    (503, "SQLITE_BUSY", False, True), (500, "INTERNAL_ERROR", False, True),
    (422, "RESOLUTION_NOT_APPLICABLE", False, False), (409, "OPERATION_REQUEST_CONFLICT", False, False),
    (404, "", False, True), (429, "", False, True),
])
def test_only_definite_refusals_of_writes_are_retryable(wired, status, code, retryable, unclear):
    body = {"code": code, "detail": "synthetic", "requestId": "rid-9"} if code else {}
    wired.responder = lambda r: httpx2.Response(status, json=body, headers={"Retry-After": "30"})
    for operation, args, _ in _writes():
        error = run(operation, *args)["error"]
        assert error["retryable"] is retryable and ("dispatch" in error) is unclear, error
        assert error.get("retry_after_seconds") == (30 if status in (429, 503) else None)
        if unclear and code:
            assert error["upstream_detail"] == "synthetic"


def test_unreadable_answers_to_writes_ask_for_a_status_check(wired):
    for response in (httpx2.Response(201, text="not json"),
                     httpx2.Response(201, content=b'{"x":"' + b"a" * (op.MAX_RESPONSE_BYTES + 10) + b'"}')):
        wired.responder = lambda r, response=response: response
        error = run(op.operation_prepare, "account.create", "request-0010", {"name": "x"}, None, None)["error"]
        assert error["code"] in ("RESPONSE", "RESPONSE_TOO_LARGE")
        assert error["dispatch"] == "possibly_sent" and error["next"] == "CHECK_STATUS"
    # Reading a status with the write key and read-only simulations never changed anything.
    wired.responder = lambda r: httpx2.Response(504, text="gateway")
    for result in (run(op.operations, "op_1", None, 20, 0), run(op.credit_simulation, "stress", {})):
        assert result["error"]["retryable"] is True and "dispatch" not in result["error"]


def test_import_rows_are_paged_and_filtered(wired):
    wired.responder = lambda r: httpx2.Response(200, json={"items": []})
    run(op.imports, "batches", None)
    assert wired.requests[-1].url.path == "/api/v1/imports"
    assert dict(wired.requests[-1].url.params) == {"limit": "50", "offset": "0"}
    run(op.imports, "batch", "batch-1", "CONFLICT_REVIEW", 200, 400)
    assert wired.requests[-1].url.path == "/api/v1/imports/batch-1"
    assert dict(wired.requests[-1].url.params) == {"status": "CONFLICT_REVIEW", "limit": "200", "offset": "400"}
    sent = len(wired.requests)
    for args in (("batches", None, "READY", 50, 0), ("batches", None, None, 101, 0), ("batch", "b", "WRONG", 50, 0),
                 ("batch", "b", None, 201, 0), ("batch", None, None, 50, 0)):
        assert run(op.imports, *args)["error"]["code"] == "ARGUMENT", args
    assert len(wired.requests) == sent


def test_write_timeout_hints_match_the_available_status_queries(wired):
    def timeout(request):
        raise httpx2.ReadTimeout("synthetic", request=request)

    wired.responder = timeout
    prepare = run(op.operation_prepare, "account.create", "request-0004", {"name": "x"}, None, None)["error"]
    assert prepare["code"] == "TIMEOUT" and prepare["dispatch"] == "possibly_sent"
    assert "openportfolio_operations" in prepare["detail"] and "requestId" in prepare["detail"]
    assert "with the same request_id" not in prepare["detail"]

    cancel = run(op.operation_cancel, "op_1")["error"]
    assert cancel["code"] == "TIMEOUT" and cancel["dispatch"] == "possibly_sent"
    assert "openportfolio_operations" in cancel["detail"] and "operation_id" in cancel["detail"]

    content = base64.b64encode(b"format_marker;external_id\n").decode()
    preview = run(op.import_preview, "PARQET_HISTORICAL_SYNTHETIC", "acc1", "synthetic.csv",
                  content, None, None)["error"]
    assert preview["code"] == "TIMEOUT" and preview["dispatch"] == "possibly_sent"
    assert "openportfolio_imports" in preview["detail"] and "batches" in preview["detail"]
    assert "proposal may exist" not in preview["detail"].lower()
    assert len(wired.requests) == 3  # writes are never retried


@pytest.mark.parametrize("status, required, phrase", [
    ("PENDING", True, "Nothing was booked"),
    ("SUCCEEDED", False, "already SUCCEEDED"),
    ("FAILED", False, "already finished"),
    ("REJECTED", False, "already finished"),
    ("CANCELLED", False, "already finished"),
    ("EXPIRED", False, "already finished"),
    ("EXECUTING", False, "currently executing"),
    ("OUTCOME_UNKNOWN", False, "outcome is unknown"),
])
def test_proposal_replay_approval_reflects_the_actual_operation_status(wired, status, required, phrase):
    wired.responder = lambda r: httpx2.Response(200, json={
        "id": "op_1", "status": status, "approvalPath": "/approvals?operation=op_1",
    })
    result = run(op.operation_prepare, "activity.create", "request-0005", {"eventType": "DEPOSIT"}, None, None)
    assert result["ok"] and result["data"]["status"] == status
    approval = result["approval"]
    assert approval["required"] is required
    assert phrase in approval["note"]
    if required:
        assert "where" in approval
    else:
        assert "where" not in approval
        assert "Only the owner can approve" not in approval["note"]
        assert "Nothing was booked" not in approval["note"]
    assert len(wired.requests) == 1


def test_tls_verification_is_always_enabled(wired, monkeypatch, tmp_path):
    seen = []
    real = op.httpx2.AsyncClient

    def factory(**kwargs):
        seen.append(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(op.httpx2, "AsyncClient", factory)
    run(op.overview, "all", None, None)
    assert seen[-1]["verify"] is True and seen[-1]["follow_redirects"] is False and seen[-1]["trust_env"] is False
    # A private CA bundle replaces the trust store but keeps verification on.
    ca = tmp_path / "ca.pem"
    ca.write_text("synthetic", encoding="utf-8")
    contexts = []
    original = ssl.create_default_context

    def fake_context(cafile=None):
        contexts.append(cafile)
        return original()

    monkeypatch.setattr(op.ssl, "create_default_context", fake_context)
    monkeypatch.setenv("OPENPORTFOLIO_CA_FILE", str(ca))
    run(op.overview, "all", None, None)
    assert contexts == [str(ca)] and isinstance(seen[-1]["verify"], ssl.SSLContext)
    monkeypatch.setenv("OPENPORTFOLIO_CA_FILE", str(tmp_path / "missing.pem"))
    assert run(op.overview, "all", None, None)["error"]["code"] == "CONFIG"


def test_cash_tool_aggregates_only_cash_accounts(wired):
    accounts = {"items": [
        {"id": "c1", "name": "Synthetic Cash", "provider": "FLATEX", "accountType": "CASH", "currency": "EUR"},
        {"id": "d1", "name": "Synthetic Depot", "provider": "FLATEX", "accountType": "DEPOT", "currency": "EUR"},
        {"id": "../x", "name": "bad", "accountType": "CASH"},
    ]}

    def responder(request):
        if request.url.path == "/api/v1/accounts":
            return httpx2.Response(200, json=accounts)
        return httpx2.Response(200, json={"accountId": "c1", "balances": [{"currency": "EUR", "amount": "10.00"}]})

    wired.responder = responder
    result = run(op.cash, None)
    assert result["ok"] and [i["accountId"] for i in result["data"]["items"]] == ["c1"]
    assert [r.url.path for r in wired.requests] == ["/api/v1/accounts", "/api/v1/accounts/c1/balance"]


def test_cash_tool_treats_a_null_account_list_from_openportfolio_as_empty(wired):
    # OpenPortfolio's Go handler serialises a nil slice as {"items": null} when no account exists.
    wired.responder = lambda r: httpx2.Response(200, json={"items": None})
    result = run(op.cash, None)
    assert result == {"ok": True, "data": {"items": [], "truncated": False}}
    assert [r.url.path for r in wired.requests] == ["/api/v1/accounts"]


def test_cash_aggregation_uses_one_shared_response_budget(wired):
    accounts = {"items": [
        {"id": "c1", "accountType": "CASH"},
        {"id": "c2", "accountType": "CASH"},
    ]}
    # Each balance response is below the per-request cap, but together they exceed
    # the aggregate cap. The old unbounded fan-out would incorrectly succeed here.
    payload = b'{"padding":"' + b"a" * (op.MAX_RESPONSE_BYTES // 2) + b'"}'

    def responder(request):
        if request.url.path == "/api/v1/accounts":
            return httpx2.Response(200, json=accounts)
        return httpx2.Response(200, content=payload)

    wired.responder = responder
    result = run(op.cash, None)
    assert result["ok"] is False and result["error"]["code"] == "RESPONSE_TOO_LARGE"
    assert len(wired.requests) == 3


def test_cash_aggregation_uses_one_shared_deadline(wired, monkeypatch):
    monkeypatch.setenv("OPENPORTFOLIO_TIMEOUT_SECONDS", "1")

    async def slow_request(method, path, **kwargs):
        await asyncio.sleep(0.6)
        if path == "/api/v1/accounts":
            return {"items": [{"id": "c1", "accountType": "CASH"}, {"id": "c2", "accountType": "CASH"}]}
        return {"balances": []}

    monkeypatch.setattr(op, "_request", slow_request)
    result = run(op.cash, None)
    assert result["ok"] is False and result["error"]["code"] == "TIMEOUT"


def test_import_preview_sends_multipart_with_write_key(wired):
    wired.responder = lambda r: httpx2.Response(202, json={"id": "batch1", "version": 1, "status": "PREVIEW"})
    content = base64.b64encode(
        b"format_marker;external_id\nPARQET_SYNTHETIC_EXAMPLE_V0;E1;2026-01-02;2026-01-04;BUY;X;X;ETF;1;10;EUR;;10;0;0;-10;EUR\n"
    ).decode()
    result = run(op.import_preview, "PARQET_HISTORICAL_SYNTHETIC", "acc1", "synthetic.csv", content, "cash1", "2026-04-30")
    assert result["ok"] and result["data"]["id"] == "batch1" and "ledger is unchanged" in result["next"]
    (request,) = wired.requests
    assert request.url.path == "/api/v1/imports" and request.headers["authorization"] == "Bearer " + WRITE_TOKEN
    raw = request.content
    for part in (b'name="sourceType"', b"PARQET_HISTORICAL_SYNTHETIC", b'name="targetAccountId"', b'name="cashAccountId"',
                 b'name="cutoverDate"', b'filename="synthetic.csv"', b"format_marker;external_id"):
        assert part in raw
    assert re.search(rb'name="sourceType"\r?\n\r?\nPARQET_HISTORICAL_SYNTHETIC', raw)
    assert not re.search(rb'name="sourceType"\r?\n\r?\nPARQET_SYNTHETIC_EXAMPLE_V0', raw)
    assert b"PARQET_SYNTHETIC_EXAMPLE_V0;E1" in raw  # the CSV format marker is document content, not sourceType
    doc = server.openportfolio_import_preview.__doc__
    assert "PARQET_HISTORICAL_SYNTHETIC" in doc
    assert "PARQET_SYNTHETIC_EXAMPLE_V0" in doc and "format marker" in doc.lower()


def test_import_preview_rejects_the_csv_format_marker_as_source_type(wired):
    content = base64.b64encode(b"format_marker;external_id\n").decode()
    result = run(op.import_preview, "PARQET_SYNTHETIC_EXAMPLE_V0", "acc1", "synthetic.csv", content, None, None)
    assert result["ok"] is False and result["error"]["code"] == "ARGUMENT"
    assert result["error"]["field"] == "source_type"
    assert wired.requests == []


def test_simulation_is_read_only_and_bounded(wired):
    result = run(op.credit_simulation, "stress", {"globalDropPct": "20"})
    assert result["ok"] and result["simulation"] is True
    assert wired.requests[-1].url.path == "/api/v1/credit/stress"
    assert wired.requests[-1].headers["authorization"] == "Bearer " + READ_TOKEN
    huge = {"x": "a" * (op.MAX_REQUEST_BYTES + 1)}
    assert run(op.credit_simulation, "trade", huge)["error"]["field"] == "request"


def test_credit_simulation_description_matches_the_openportfolio_contract():
    doc = server.openportfolio_credit_simulation.__doc__
    for field in (
        "facilityId", "asOf", "scenarioName", "globalDropPct", "assetClassDrops", "instrumentDrops",
        "globalLendingReductionPct", "instrumentLendingFactorsPct", "creditDeltaEur", "interestRateDeltaPct",
        "side", "instrumentId", "grossAmountEur", "feeEur", "fundingSource", "overrideLendingPct",
    ):
        assert field in doc
    for obsolete in ("lendingHaircuts", "rateChange"):
        assert obsolete not in doc
    assert not re.search(r"\bcreditDelta\b", doc)
    assert "decimal string" in doc and "object" in doc


def test_operation_kinds_match_the_openportfolio_registry_exactly():
    assert op.OPERATION_KINDS == (
        "account.create", "portfolio.create", "portfolio.update", "instrument.create",
        "credit_facility.create", "credit_facility.assign_collateral", "lending_factor.upsert",
        "credit_rate.upsert", "activity.create", "activity.revise", "transfer.create", "transfer.revise",
        "import.commit", "parqet_sync.commit",
    )
    assert op.OPERATION_STATUSES == (
        "PENDING", "EXECUTING", "SUCCEEDED", "FAILED", "REJECTED", "CANCELLED", "EXPIRED",
        "OUTCOME_UNKNOWN",
    )


def test_openportfolio_tools_are_oauth_only_scoped_and_hidden_on_lan(apps):
    lan, public, _ = apps
    assert listeners.OPENPORTFOLIO_TOOLS <= listeners.OAUTH_ONLY
    lan_tools, _ = tools_list(lan)
    assert not {t["name"] for t in lan_tools} & listeners.OPENPORTFOLIO_TOOLS
    public_tools, _ = tools_list(public, tokens(public, scope="mcp:read mcp:write offline_access")["access_token"])
    names = {t["name"] for t in public_tools}
    assert listeners.OPENPORTFOLIO_TOOLS <= names
    writes = {"openportfolio_operation_prepare", "openportfolio_operation_cancel", "openportfolio_import_preview",
              "openportfolio_sync"}
    for tool in public_tools:
        if tool["name"] in listeners.OPENPORTFOLIO_TOOLS:
            expected = "mcp:write" if tool["name"] in writes else "mcp:read"
            assert tool["securitySchemes"] == [{"type": "oauth2", "scopes": [expected]}]
            assert tool["annotations"]["readOnlyHint"] is (tool["name"] not in writes)
            assert tool["annotations"]["destructiveHint"] is False
    # Parqet stays a separate connector: CK MCP defines no Parqet tools and no colliding names.
    assert not [n for n in names if n.startswith("parqet")]


def _call_tool(client, headers, name, arguments):
    response = client.post("/mcp", headers=headers, json={
        "jsonrpc": "2.0", "id": 41, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    return rpc_response(response)["result"]


def test_operator_allowlist_is_enforced_end_to_end_over_mcp_transport(apps, monkeypatch, tmp_path):
    """F-07: the real ck_owner identity must pass the allowlist, not only a test ContextVar."""
    lan, public, oauth = apps
    monkeypatch.setenv("OPENPORTFOLIO_URL", BASE)
    monkeypatch.setenv("OPENPORTFOLIO_READ_TOKEN_FILE", secret(tmp_path, "read.token", READ_TOKEN))
    monkeypatch.setenv("OPENPORTFOLIO_WRITE_TOKEN_FILE", secret(tmp_path, "write.token", WRITE_TOKEN))
    monkeypatch.setenv("OPENPORTFOLIO_OPERATORS", OWNER_A)
    monkeypatch.delenv("OPENPORTFOLIO_CA_FILE", raising=False)
    monkeypatch.delenv("OPENPORTFOLIO_TIMEOUT_SECONDS", raising=False)
    upstream = Upstream()
    monkeypatch.setattr(op, "_transport", httpx2.MockTransport(upstream))
    token = tokens(public, scope="mcp:read mcp:write offline_access")["access_token"]
    _, headers = tools_list(public, token)

    upstream.responder = lambda r: httpx2.Response(200, json={"netEur": "1.00"})
    result = _call_tool(public, headers, "openportfolio_overview", {})
    assert result.get("isError") is not True
    assert json.loads(result["content"][0]["text"]) == {"ok": True, "data": {"netEur": "1.00"}}
    assert [r.url.path for r in upstream.requests] == ["/api/v1/summary"]
    assert upstream.requests[0].headers["authorization"] == "Bearer " + READ_TOKEN

    # A second valid OAuth client identity has a different derived ck_owner digest. It must
    # receive FORBIDDEN while OWNER_A remains allowlisted and never reach the upstream.
    oauth.store.cache_client(OTHER_CLIENT, dict(META, client_id=OTHER_CLIENT, redirect_uris=[OTHER_REDIRECT]))
    other_code = authorize(public, client_id=OTHER_CLIENT, redirect_uri=OTHER_REDIRECT)
    other_token = exchange(public, other_code, client_id=OTHER_CLIENT,
                           redirect_uri=OTHER_REDIRECT).json()["access_token"]
    _, other_headers = tools_list(public, other_token)
    assert hashlib.sha256(json.dumps(["owner", OTHER_CLIENT]).encode()).hexdigest() != OWNER_A
    upstream.requests.clear()
    result = _call_tool(public, other_headers, "openportfolio_overview", {})
    assert result.get("isError") is not True
    body = json.loads(result["content"][0]["text"])
    assert body["ok"] is False and body["error"]["code"] == "FORBIDDEN"
    assert upstream.requests == []

    # Unauthenticated LAN and legacy static tokens stay outside the OAuth-only surface.
    for client, token in ((lan, None), (public, "test-only-legacy-token")):
        listed, legacy_headers = tools_list(client, token)
        assert not ({tool["name"] for tool in listed} & listeners.OPENPORTFOLIO_TOOLS)
        result = _call_tool(client, legacy_headers, "openportfolio_overview", {})
        assert result.get("isError") is True
        assert "authenticated OAuth listener" in result["content"][0]["text"]
    assert upstream.requests == []


# ----------------------------------------------------------------------------- Parqet sync (M7)


def _part(content="[]\n", sha="a" * 64, part=1, parts=2):
    return ("PARQET_SYNC", None, None, None, None, None, content, sha, part, parts)


def test_parqet_sync_part_is_forwarded_unchanged(wired):
    text = '["Gebühr \\"x\\"",4.2e-7]\n'
    wired.responder = lambda r: httpx2.Response(
        202, json={"id": "run-1", "status": "UPLOADING", "missingParts": [2]})
    out = run(op.import_preview, *_part(text))
    assert out["ok"] and "missingParts" in out["next"]
    request = wired.requests[-1]
    assert request.method == "POST" and request.headers["authorization"] == "Bearer " + WRITE_TOKEN
    assert json.loads(request.content) == {"contentSha256": "a" * 64, "part": 1, "parts": 2, "content": text}
    wired.responder = lambda r: httpx2.Response(202, json={"id": "run-1", "status": "READY"})
    assert "parqet_sync.commit" in run(op.import_preview, *_part(part=2))["next"]


@pytest.mark.parametrize("args", [
    _part(content=""), _part(content="x" * (op.MAX_SYNC_PART_BYTES + 1)), _part(content="ü" * (40 << 10)),
    _part(content=None), _part(sha="A" * 64), _part(sha=None), _part(part=3), _part(part=0), _part(parts=101),
    _part(part=True), _part(part=None), _part(parts=None),
    ("PARQET_SYNC", "acc1", None, None, None, None, "x", "a" * 64, 1, 1),
    ("FLATEX_PDF", "acc1", "a.pdf", "eA==", None, None, "x", None, None, None),
])
def test_parqet_sync_part_arguments_are_checked_before_any_request(wired, args):
    before = len(wired.requests)
    assert run(op.import_preview, *args)["error"]["code"] == "ARGUMENT"
    assert len(wired.requests) == before


def test_parqet_sync_state_and_run(wired):
    run(op.imports, "parqet_sync", None, None, 20, 0)
    assert wired.requests[-1].url.path == "/api/v1/parqet-sync"
    assert dict(wired.requests[-1].url.params) == {"limit": "20", "offset": "0"}
    run(op.imports, "parqet_sync", "run-1")
    assert wired.requests[-1].url.path == "/api/v1/parqet-sync/run-1"
    assert wired.requests[-1].headers["authorization"] == "Bearer " + READ_TOKEN


def test_parqet_sync_timeout_is_retryable_only_with_proof(wired):
    wired.responder = lambda r: httpx2.Response(504, json={"code": "SYNC_PREVIEW_TIMEOUT"})
    error = run(op.import_preview, *_part())["error"]
    assert error["retryable"] is True and "next" not in error
    wired.responder = lambda r: httpx2.Response(504, text="<html>")
    error = run(op.import_preview, *_part())["error"]
    assert error["next"] == "CHECK_STATUS" and "sent again" in error["detail"]


def test_sync_starts_the_openportfolio_sync_once_with_the_write_key(wired):
    result = {"status": "APPLIED", "trigger": "EXTERNAL", "runId": "run-1", "valuationRevision": 7,
              "changes": {"added": 1, "changed": 0, "deleted": 0}, "quotes": {"status": "SUCCEEDED", "updated": 2}}
    wired.responder = lambda r: httpx2.Response(200, json=result)
    assert run(op.sync) == {"ok": True, "data": result}
    (request,) = wired.requests
    assert (request.method, request.url.path) == ("POST", "/api/v1/integrations/parqet/trigger")
    assert request.headers["authorization"] == "Bearer " + WRITE_TOKEN and json.loads(request.content) == {}
    # OpenPortfolio answers after at most 45 seconds; the default deadline would cut that off.
    assert request.extensions["timeout"]["read"] == op.SYNC_TIMEOUT_SECONDS


@pytest.mark.parametrize("status, hint", [
    ("UNCHANGED", None), ("PENDING_APPROVAL", "owner reviews"), ("BLOCKED", "blockers"), ("FAILED", "in a loop"),
    ("SKIPPED", "in a loop"), ("ALREADY_RUNNING", "no second one"), ("RUNNING", "no second one"),
])
def test_sync_status_tells_the_next_step(wired, status, hint):
    wired.responder = lambda r: httpx2.Response(202 if "RUNNING" in status else 200, json={"status": status})
    out = run(op.sync)
    assert out["ok"] and out["data"] == {"status": status}
    assert (hint in out["next"]) if hint else "next" not in out


@pytest.mark.parametrize("response, code, text", [
    (httpx2.Response(403, json={"code": "PARQET_EXTERNAL_SYNC_DISABLED", "detail": "x"}), "UPSTREAM", "Only the owner"),
    (httpx2.Response(403, json={"code": "INSUFFICIENT_SCOPE", "detail": "x"}), "UPSTREAM", "rotate"),
    (httpx2.Response(504, text="<html>"), "UPSTREAM", "before calling again"),
    (httpx2.Response(200, json=[]), "RESPONSE", "before calling again"),
])
def test_sync_refusal_and_unclear_answer(wired, response, code, text):
    wired.responder = lambda r: response
    error = run(op.sync)["error"]
    assert error["code"] == code and text in error["detail"] and len(wired.requests) == 1
    assert ("next" in error) is ("before calling" in text)


def test_sync_needs_mcp_write_and_stays_closed_to_the_openclaw_read_token(monkeypatch):
    assert listeners.required_scope("openportfolio_sync") == "mcp:write"
    monkeypatch.setattr(op, "is_operator", lambda owner: True)
    assert listeners.openclaw_may_use("openportfolio_imports") and not listeners.openclaw_may_use("openportfolio_sync")
