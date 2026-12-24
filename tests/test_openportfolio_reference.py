"""Opt-in reference contract tests against an isolated OpenPortfolio server (M6.1a, M6.3b contract).

They run only when the M6_REFERENCE_* environment variables point to a throwaway server
with synthetic data; the offline pytest suite skips them. See docs/openportfolio-integration.md
for the reference-server setup.
"""
from __future__ import annotations

import asyncio
import base64
import http.cookiejar
import json
import os
from pathlib import Path
import re
import ssl
import urllib.error
import urllib.request
import uuid

import pytest

import openportfolio_client as op
from openclaw_models import actor
from listeners import OPENPORTFOLIO_TOOLS


REFERENCE = os.environ.get("M6_REFERENCE_URL")
pytestmark = pytest.mark.skipif(
    not REFERENCE,
    reason="set M6_REFERENCE_* variables to run against an isolated OpenPortfolio server",
)

CSV_HEADER = (
    "format_marker;external_id;trade_date;value_date;event_type;isin;instrument_name;asset_class;"
    "quantity;unit_price;trade_currency;fx_rate_quote_per_eur;gross_amount;fee_amount;tax_amount;"
    "net_cash_amount;cash_currency"
)
COST_KEYS = {"totalFeesEur", "totalTaxesEur", "netCashDeltaEur"}
TARGET_KINDS = {
    "portfolio.update", "credit_facility.assign_collateral", "activity.revise",
    "transfer.revise", "import.commit", "parqet_sync.commit",
}


class Owner:
    """Owner browser-session helper for synthetic setup and direct REST comparisons."""

    def __init__(self, url, ca_file, password):
        self.base = url.rstrip("/")
        self.password = password
        self.csrf = ""
        context = ssl.create_default_context(cafile=ca_file)
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            urllib.request.HTTPSHandler(context=context),
        )

    def call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.base + path, data=data, method=method)
        request.add_header("Content-Type", "application/json")
        if self.csrf:
            request.add_header("X-CSRF-Token", self.csrf)
        try:
            with self.opener.open(request, timeout=15) as response:
                return response.status, json.loads(response.read() or b"null")
        except urllib.error.HTTPError as error:
            raw = error.read()
            try:
                return error.code, json.loads(raw or b"null")
            except ValueError:
                return error.code, raw.decode("utf-8", "replace")

    def login(self):
        status, body = self.call("POST", "/api/v1/auth/login",
                                 {"username": "owner", "password": self.password})
        assert status == 200, (status, body)
        self.csrf = body["csrfToken"]

    def create_account(self, name, account_type, collateral_eligible=False):
        status, body = self.call("POST", "/api/v1/accounts", {
            "name": name, "provider": "FLATEX", "accountType": account_type, "currency": "EUR",
            "collateralEligible": collateral_eligible,
        })
        assert status == 201, (status, body)
        return body["id"]

    def deposit(self, account_id, amount):
        status, body = self.call("POST", "/api/v1/activities", {
            "eventType": "DEPOSIT", "tradeDate": "2026-12-01", "primaryAccountId": account_id,
            "sourceType": "MANUAL",
            "legs": [{"accountId": account_id, "legRole": "CASH", "amount": amount, "currency": "EUR"}],
        })
        assert status == 201, (status, body)
        return body

    def post(self, path, body):
        return self.call("POST", path, body)

    def get(self, path):
        return self.call("GET", path)

    def ledger_total(self):
        status, body = self.get("/api/v1/activities?limit=1")
        assert status == 200, (status, body)
        return body["total"]

    def costs(self, account_id=None):
        path = "/api/v1/costs" + ("?accountId=" + account_id if account_id else "")
        status, body = self.get(path)
        assert status == 200, (status, body)
        return body


@pytest.fixture
def reference(monkeypatch):
    if not REFERENCE:
        pytest.skip("reference server not configured")
    monkeypatch.setenv("OPENPORTFOLIO_URL", REFERENCE)
    monkeypatch.setenv("OPENPORTFOLIO_CA_FILE", os.environ["M6_REFERENCE_CA_FILE"])
    monkeypatch.setenv("OPENPORTFOLIO_READ_TOKEN_FILE", os.environ["M6_REFERENCE_READ_TOKEN_FILE"])
    monkeypatch.setenv("OPENPORTFOLIO_WRITE_TOKEN_FILE", os.environ["M6_REFERENCE_WRITE_TOKEN_FILE"])
    monkeypatch.setenv("OPENPORTFOLIO_OPERATORS", os.environ["M6_REFERENCE_OPERATORS"])
    monkeypatch.setenv("OPENPORTFOLIO_TIMEOUT_SECONDS", "15")
    monkeypatch.setattr(op, "_transport", None)
    owner = Owner(REFERENCE, os.environ["M6_REFERENCE_CA_FILE"], os.environ["M6_REFERENCE_OWNER_PASSWORD"])
    owner.login()
    marker = actor.set(os.environ["M6_REFERENCE_OPERATORS"].split(",")[0].strip())
    try:
        yield owner
    finally:
        actor.reset(marker)


def run(operation, *args):
    return asyncio.run(op.dispatch(operation, *args))


def test_reference_parqet_import_preview_and_unchanged_ledger(reference):
    tag = uuid.uuid4().hex[:8]
    depot = reference.create_account("M6A Reference Depot " + tag, "DEPOT", True)
    cash = reference.create_account("M6A Reference Cash " + tag, "CASH", True)
    before = reference.ledger_total()
    csv = "\n".join([
        CSV_HEADER,
        f"PARQET_SYNTHETIC_EXAMPLE_V0;M6A-{tag};2026-01-15;2026-01-17;BUY;IE00B4L5Y983;"
        "Synthetic World UCITS ETF;ETF;10;100.00;EUR;;1000.00;5.90;0.00;-1005.90;EUR",
    ]) + "\n"
    content = base64.b64encode(csv.encode()).decode()

    # The CSV format marker is not the API enum; it must be rejected locally before any request.
    marker = run(op.import_preview, "PARQET_SYNTHETIC_EXAMPLE_V0", depot, "synthetic.csv", content, cash, "2026-04-30")
    assert marker["ok"] is False and marker["error"]["code"] == "ARGUMENT"

    result = run(op.import_preview, "PARQET_HISTORICAL_SYNTHETIC", depot, "synthetic.csv",
                 content, cash, "2026-04-30")
    assert result["ok"] is True, result
    batch = result["data"]
    assert batch["sourceType"] == "PARQET_HISTORICAL_SYNTHETIC"
    assert batch["status"] == "PREVIEW_READY"
    assert batch["totals"]["readyCount"] == 1
    assert "items" not in batch  # the preview answer is a summary (M6.3b)
    assert reference.ledger_total() == before
    stored = run(op.imports, "batch", batch["id"])
    assert stored["ok"] and stored["data"]["id"] == batch["id"]
    assert stored["data"]["items"][0]["status"] == "READY" and stored["data"]["itemsPage"]["total"] == 1
    conflicts = run(op.imports, "batch", batch["id"], "CONFLICT_REVIEW", 50, 0)
    assert conflicts["ok"] and conflicts["data"]["items"] == [] and conflicts["data"]["itemsPage"]["total"] == 0
    transactions = run(op.transactions, None, "all", None, None, None, None, 50, 0)
    assert transactions["ok"] and transactions["data"]["total"] == before


def test_reference_import_commit_needs_the_current_owner_review(reference):
    """M6.3b: valid resolutions only, approval bound to the displayed review, compact result."""
    tag = uuid.uuid4().hex[:8]
    depot = reference.create_account("M63B Depot " + tag, "DEPOT", True)
    cash = reference.create_account("M63B Cash " + tag, "CASH", True)
    csv = "\n".join([CSV_HEADER] + [
        f"PARQET_SYNTHETIC_EXAMPLE_V0;M63B-{tag}-{i};2026-01-15;2026-01-17;BUY;IE00B4L5Y983;"
        f"Synthetic World UCITS ETF;ETF;{i + 1};100.00;EUR;;{i + 1}00.00;0.00;0.00;-{i + 1}00.00;EUR" for i in range(60)
    ]) + "\n"
    preview = run(op.import_preview, "PARQET_HISTORICAL_SYNTHETIC", depot, "synthetic.csv",
                  base64.b64encode(csv.encode()).decode(), cash, "2026-04-30")
    assert preview["ok"] and preview["data"]["totals"]["readyCount"] == 60, preview
    batch = preview["data"]["id"]
    row = run(op.imports, "batch", batch, None, 50, 50)["data"]
    assert len(row["items"]) == 10 and row["itemsPage"]["hasMore"] is False
    body = {"expectedVersion": 0, "resolutions": {row["items"][0]["id"]: "SKIP_AS_DUPLICATE"}}
    refused = run(op.operation_prepare, "import.commit", "m63b-bad-" + tag, body, batch, None)
    assert refused["error"]["status"] == 422 and refused["error"]["upstream_code"] == "RESOLUTION_NOT_APPLICABLE"

    before = reference.ledger_total()
    prepared = run(op.operation_prepare, "import.commit", "m63b-ok-" + tag, {"expectedVersion": 0}, batch, None)
    assert prepared["ok"], prepared
    path = "/api/v1/operations/" + prepared["data"]["id"]
    status, problem = reference.post(path + "/approve", {"payloadSha256": prepared["data"]["payloadSha256"]})
    assert status == 422 and problem["code"] == "REVIEW_DIGEST_REQUIRED", (status, problem)
    status, view = reference.get(path)
    assert status == 200 and view["review"]["import"]["book"] == 60
    status, done = reference.post(path + "/approve", {
        "payloadSha256": view["payloadSha256"], "reviewSha256": view["reviewSha256"]})
    assert status == 200 and done["status"] == "SUCCEEDED", (status, done)
    seen = run(op.operations, prepared["data"]["id"], None, 20, 0)["data"]
    assert seen["result"]["committedCount"] == 60 and "review" not in seen
    assert reference.ledger_total() == before + 60


def test_reference_costs_supports_only_account_id_filter(reference):
    tag = uuid.uuid4().hex[:8]
    first = reference.create_account("M6A Cost First " + tag, "CASH")
    second = reference.create_account("M6A Cost Second " + tag, "CASH")
    reference.deposit(first, "10.00")
    reference.deposit(second, "20.00")

    direct_first = reference.costs(first)
    direct_second = reference.costs(second)
    direct_all = reference.costs()
    assert set(direct_first) == set(direct_second) == set(direct_all) == COST_KEYS
    assert direct_first["netCashDeltaEur"] == "10.00"
    assert direct_second["netCashDeltaEur"] == "20.00"
    assert direct_first["netCashDeltaEur"] != direct_all["netCashDeltaEur"]

    first_result = run(op.performance, "costs", "all", None, None, None, first)
    second_result = run(op.performance, "costs", "all", None, None, None, second)
    all_result = run(op.performance, "costs", "all", None, None, None, None)
    assert first_result == {"ok": True, "data": direct_first}
    assert second_result == {"ok": True, "data": direct_second}
    assert all_result == {"ok": True, "data": direct_all}

    # Unsupported filters are rejected before a request, not silently forwarded upstream.
    rejected = run(op.performance, "costs", "flatex", None, None, None, first)
    assert rejected["ok"] is False and rejected["error"]["code"] == "ARGUMENT"
    assert rejected["error"]["field"] == "scope"


def test_reference_stress_and_trade_contract_fields(reference):
    tag = uuid.uuid4().hex[:8]
    depot = reference.create_account("M6A Stress Depot " + tag, "DEPOT", True)
    credit = reference.create_account("M6A Stress Credit " + tag, "CREDIT_FACILITY")
    status, facility = reference.post("/api/v1/credit-facilities", {
        "name": "M6A Stress Facility " + tag, "creditAccountId": credit, "contractCurrency": "EUR",
        "creditLimit": "1000.00", "ruleVersion": "SYNTHETIC_M6_1A", "collateralAccountIds": [depot],
    })
    assert status == 201, (status, facility)
    facility_id = facility["id"]
    status, instrument = reference.post("/api/v1/instruments", {
        "name": "M6A Stress ETF " + tag, "assetClass": "ETF", "isin": "IE00M61A" + tag[:4], "quantityScale": 6,
    })
    assert status == 201, (status, instrument)

    stress = {
        "facilityId": facility_id,
        "asOf": "2026-12-20",
        "scenarioName": "M6.1a synthetic contract",
        "globalDropPct": "20.00",
        "assetClassDrops": {"ETF": "10.00"},
        "instrumentDrops": {"inst-synthetic": "5.00"},
        "globalLendingReductionPct": "10.00",
        "instrumentLendingFactorsPct": {"inst-synthetic": "50.00"},
        "creditDeltaEur": "100.00",
        "interestRateDeltaPct": "+1.50",
    }
    result = run(op.credit_simulation, "stress", stress)
    assert result["ok"] is True and result["simulation"] is True, result
    data = result["data"]
    assert data["simulationOnly"] is True and data["nonBinding"] is True
    assert data["scenarioName"] == stress["scenarioName"]
    assert data["appliedInput"] == stress
    for key in ("baseline", "stressed", "positions", "warnings"):
        assert key in data

    obsolete = run(op.credit_simulation, "stress", dict(stress, lendingHaircuts="10.00"))
    assert obsolete["ok"] is False
    assert obsolete["error"]["code"] == "UPSTREAM"
    assert obsolete["error"]["status"] == 422 and obsolete["error"]["upstream_code"] == "INVALID_JSON"

    trade = {
        "facilityId": facility_id,
        "asOf": "2026-12-20",
        "side": "BUY",
        "instrumentId": instrument["id"],
        "grossAmountEur": "100.00",
        "feeEur": "1.00",
        "fundingSource": "CASH",
        "overrideLendingPct": "50.00",
    }
    trade_result = run(op.credit_simulation, "trade", trade)
    assert trade_result["ok"] is True and trade_result["simulation"] is True, trade_result
    assert trade_result["data"]["simulationOnly"] is True and trade_result["data"]["nonBinding"] is True
    assert trade_result["data"]["side"] == "BUY" and trade_result["data"]["instrumentId"] == instrument["id"]

    bad_trade = run(op.credit_simulation, "trade", dict(trade, tradeAmountEur="100.00"))
    assert bad_trade["ok"] is False and bad_trade["error"]["upstream_code"] == "INVALID_JSON"


def test_reference_every_operation_kind_is_known(reference):
    for index, kind in enumerate(op.OPERATION_KINDS):
        needs_target = kind in TARGET_KINDS
        result = run(
            op.operation_prepare,
            kind,
            "m6a-kind-%02d-%s" % (index, uuid.uuid4().hex[:8]),
            {"__m6_unknown_field__": True},
            "synthetic-target" if needs_target else None,
            0 if kind == "portfolio.update" else None,
        )
        assert result["ok"] is False, (kind, result)
        error = result["error"]
        assert error["code"] == "UPSTREAM" and error["status"] == 422, (kind, error)
        assert error["upstream_code"] == "INVALID_OPERATION_BODY", (kind, error)


def test_reference_operation_registry_matches_source_when_available():
    source = os.environ.get("M6_REFERENCE_SOURCE_DIR")
    if not source:
        pytest.skip("set M6_REFERENCE_SOURCE_DIR to the OpenPortfolio checkout for exact registry parity")
    text = Path(source, "internal/api/operations_http.go").read_text(encoding="utf-8")
    registry = set(re.findall(r'^\s*"([a-z_]+\.[a-z_]+)":\s*\{', text, re.MULTILINE))
    assert set(op.OPERATION_KINDS) == registry


def test_reference_all_15_tools_reach_their_rest_contracts(reference):
    tag = uuid.uuid4().hex[:8]
    depot = reference.create_account("M6A Map Depot " + tag, "DEPOT", True)
    cash = reference.create_account("M6A Map Cash " + tag, "CASH", True)
    credit = reference.create_account("M6A Map Credit " + tag, "CREDIT_FACILITY")
    status, facility = reference.post("/api/v1/credit-facilities", {
        "name": "M6A Map Facility " + tag, "creditAccountId": credit, "contractCurrency": "EUR",
        "creditLimit": "1000.00", "ruleVersion": "SYNTHETIC_M6_1A", "collateralAccountIds": [depot],
    })
    assert status == 201, (status, facility)
    facility_id = facility["id"]
    status, instrument = reference.post("/api/v1/instruments", {
        "name": "M6A Map ETF " + tag, "assetClass": "ETF", "isin": "IE00M61B" + tag[:4], "quantityScale": 6,
    })
    assert status == 201, (status, instrument)
    reference.deposit(cash, "500.00")

    csv = "\n".join([
        CSV_HEADER,
        f"PARQET_SYNTHETIC_EXAMPLE_V0;M6A-MAP-{tag};2026-01-15;2026-01-17;BUY;IE00B4L5Y983;"
        "Synthetic World UCITS ETF;ETF;10;100.00;EUR;;1000.00;5.90;0.00;-1005.90;EUR",
    ]) + "\n"
    preview = run(op.import_preview, "PARQET_HISTORICAL_SYNTHETIC", depot, "synthetic.csv",
                  base64.b64encode(csv.encode()).decode(), cash, "2026-04-30")
    assert preview["ok"] is True, preview
    batch_id = preview["data"]["id"]
    prepare = run(
        op.operation_prepare, "account.create", "m6a-map-" + tag,
        {"name": "M6A Map Pending " + tag, "provider": "FLATEX", "accountType": "CASH", "currency": "EUR"},
        None, None,
    )
    assert prepare["ok"] is True and prepare["data"]["status"] == "PENDING", prepare
    operation_id = prepare["data"]["id"]
    cancel = run(op.operation_cancel, operation_id)
    assert cancel["ok"] is True and cancel["data"]["status"] == "CANCELLED", cancel

    stress = {
        "facilityId": facility_id, "asOf": "2026-12-20", "globalDropPct": "20.00",
        "assetClassDrops": {"ETF": "10.00"}, "creditDeltaEur": "100.00",
        "interestRateDeltaPct": "+1.50",
    }
    trade = {
        "facilityId": facility_id, "asOf": "2026-12-20", "side": "BUY", "instrumentId": instrument["id"],
        "grossAmountEur": "100.00", "feeEur": "1.00", "fundingSource": "CASH", "overrideLendingPct": "50.00",
    }
    coverage = {
        "openportfolio_overview": [("overview", lambda: run(op.overview, "all", "2026-12-20", None))],
        "openportfolio_master_data": [("accounts", lambda: run(op.master_data, "accounts", None))],
        "openportfolio_positions": [("positions", lambda: run(op.positions, "all", "2026-12-20", None, 50, 0))],
        "openportfolio_transactions": [
            ("transactions", lambda: run(op.transactions, None, "all", None, None, None, None, 50, 0)),
        ],
        "openportfolio_performance": [
            ("performance", lambda: run(op.performance, "performance", "all", None, "2026-01-01", "2026-12-31", None)),
            ("allocation", lambda: run(op.performance, "allocation", "all", "2026-12-20", None, None, None)),
            ("costs", lambda: run(op.performance, "costs", "all", None, None, None, cash)),
        ],
        "openportfolio_income": [("income", lambda: run(op.income, "all", None))],
        "openportfolio_cash": [("cash", lambda: run(op.cash, None)), ("cash_one", lambda: run(op.cash, cash))],
        "openportfolio_credit": [
            ("overview", lambda: run(op.credit, "overview", "all", "2026-12-20", facility_id, None, None)),
            ("risk", lambda: run(op.credit, "risk", "all", "2026-12-20", facility_id, None, None)),
            ("history", lambda: run(op.credit, "history", "all", None, facility_id, "2026-01-01", "2026-12-31")),
            ("rates", lambda: run(op.credit, "rates", "all", None, facility_id, None, None)),
            ("reported", lambda: run(op.credit, "reported", "all", None, facility_id, None, None)),
            ("scenarios", lambda: run(op.credit, "scenarios", "all", None, facility_id, None, None)),
        ],
        "openportfolio_collateral": [
            ("collateral", lambda: run(op.collateral, "collateral", "2026-12-20", facility_id)),
            ("lending_factors", lambda: run(op.collateral, "lending_factors", None, None)),
        ],
        "openportfolio_credit_simulation": [
            ("stress", lambda: run(op.credit_simulation, "stress", stress)),
            ("trade", lambda: run(op.credit_simulation, "trade", trade)),
        ],
        "openportfolio_imports": [
            ("batches", lambda: run(op.imports, "batches", None)),
            ("batch", lambda: run(op.imports, "batch", batch_id)),
            ("migration_plan", lambda: run(op.imports, "migration_plan", None)),
            ("sync_status", lambda: run(op.imports, "sync_status", None)),
        ],
        "openportfolio_operations": [
            ("list", lambda: run(op.operations, None, None, 20, 0)),
            ("get", lambda: run(op.operations, operation_id, None, 20, 0)),
        ],
        "openportfolio_operation_prepare": [("prepare", lambda: prepare)],
        "openportfolio_operation_cancel": [("cancel", lambda: cancel)],
        "openportfolio_import_preview": [("preview", lambda: preview)],
        # A fresh reference server refuses: the owner has not allowed external triggers.
        "openportfolio_sync": [("refused", lambda: {
            "ok": run(op.sync)["error"].get("upstream_code") == "PARQET_EXTERNAL_SYNC_DISABLED"})],
    }
    assert set(coverage) == set(OPENPORTFOLIO_TOOLS)
    failures = []
    for tool, calls in coverage.items():
        for label, call in calls:
            result = call()
            if result.get("ok") is not True:
                failures.append((tool, label, result))
    assert not failures, failures
