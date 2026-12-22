"""OpenPortfolio REST integration (M6): configuration, authorization, transport limits and tool exposure.

Synthetic tokens and synthetic data only; the upstream is an in-process httpx2 MockTransport.
"""
import asyncio
import base64
import hashlib
import json
import os
import ssl

import httpx2
import pytest

import listeners
import openportfolio_client as op
from openclaw_models import actor
from test_oauth import apps, config, password_hash, tokens, tools_list  # noqa: F401 (fixtures)

ACTOR = hashlib.sha256(b"synthetic-owner").hexdigest()
OTHER = hashlib.sha256(b"someone-else").hexdigest()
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
    assert error["code"] == "TIMEOUT" and error["dispatch"] == "possibly_sent" and "request_id" in error["detail"]

    def refused(request):
        raise httpx2.ConnectError("connect to https://openportfolio.example.test failed", request=request)

    wired.responder = refused
    error = run(op.overview, "all", None, None)["error"]
    assert error == {"code": "UNAVAILABLE", "cause": "ConnectError", "dispatch": "unknown"}
    assert "example.test" not in json.dumps(error)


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
    content = base64.b64encode(b"format_marker;external_id\n").decode()
    result = run(op.import_preview, "PARQET_SYNTHETIC_EXAMPLE_V0", "acc1", "synthetic.csv", content, "cash1", "2026-04-30")
    assert result["ok"] and result["data"]["id"] == "batch1" and "ledger is unchanged" in result["next"]
    (request,) = wired.requests
    assert request.url.path == "/api/v1/imports" and request.headers["authorization"] == "Bearer " + WRITE_TOKEN
    raw = request.content
    for part in (b'name="sourceType"', b"PARQET_SYNTHETIC_EXAMPLE_V0", b'name="targetAccountId"', b'name="cashAccountId"',
                 b'name="cutoverDate"', b'filename="synthetic.csv"', b"format_marker;external_id"):
        assert part in raw


def test_simulation_is_read_only_and_bounded(wired):
    result = run(op.credit_simulation, "stress", {"globalDropPct": "20"})
    assert result["ok"] and result["simulation"] is True
    assert wired.requests[-1].url.path == "/api/v1/credit/stress"
    assert wired.requests[-1].headers["authorization"] == "Bearer " + READ_TOKEN
    huge = {"x": "a" * (op.MAX_REQUEST_BYTES + 1)}
    assert run(op.credit_simulation, "trade", huge)["error"]["field"] == "request"


def test_operation_kinds_match_the_openportfolio_registry():
    assert len(set(op.OPERATION_KINDS)) == len(op.OPERATION_KINDS) == 13
    assert all(kind.count(".") == 1 for kind in op.OPERATION_KINDS)


def test_openportfolio_tools_are_oauth_only_scoped_and_hidden_on_lan(apps):
    lan, public, _ = apps
    assert listeners.OPENPORTFOLIO_TOOLS <= listeners.OAUTH_ONLY
    lan_tools, _ = tools_list(lan)
    assert not {t["name"] for t in lan_tools} & listeners.OPENPORTFOLIO_TOOLS
    public_tools, _ = tools_list(public, tokens(public, scope="mcp:read mcp:write offline_access")["access_token"])
    names = {t["name"] for t in public_tools}
    assert listeners.OPENPORTFOLIO_TOOLS <= names
    writes = {"openportfolio_operation_prepare", "openportfolio_operation_cancel", "openportfolio_import_preview"}
    for tool in public_tools:
        if tool["name"] in listeners.OPENPORTFOLIO_TOOLS:
            expected = "mcp:write" if tool["name"] in writes else "mcp:read"
            assert tool["securitySchemes"] == [{"type": "oauth2", "scopes": [expected]}]
            assert tool["annotations"]["readOnlyHint"] is (tool["name"] not in writes)
            assert tool["annotations"]["destructiveHint"] is False
    # Parqet stays a separate connector: CK MCP defines no Parqet tools and no colliding names.
    assert not [n for n in names if n.startswith("parqet")]
