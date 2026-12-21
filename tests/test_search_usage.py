"""Offline tests for search_usage.py SQLite ledger (v0.5.0 M2)."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import sqlite3
import subprocess
import sys

import pytest

from search_usage import (
    DEEPSEEK_COST_MICROUSD,
    ReservationRequest,
    SearchUsageLedger,
    _cli,
)


def _ts(year, month, day, hour=12, minute=0, second=0) -> float:
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc).timestamp()


def test_fresh_db_locks_deepseek_and_allows_keyless(tmp_path):
    db = tmp_path / "usage.sqlite3"
    ledger = SearchUsageLedger(db, wall_clock=lambda: _ts(2026, 12, 21, 10, 0))
    res = ledger.reserve_sync(
        [
            ReservationRequest("deepseek", 10, 50, 1000, DEEPSEEK_COST_MICROUSD),
            ReservationRequest("tavily_keyless", 5, 100, 1000, 0),
        ],
        paid_monthly_limit_microusd=750_000,
    )
    assert res["deepseek"].allowed is False
    assert res["deepseek"].code == "SEARCH_BUDGET_UNAVAILABLE"
    assert res["deepseek"].reason == "provider_locked"
    assert res["tavily_keyless"].allowed is True


def test_unlock_and_persistence_across_restarts(tmp_path):
    db = tmp_path / "usage.sqlite3"
    clock = lambda: _ts(2026, 12, 21, 10, 0)
    ledger1 = SearchUsageLedger(db, wall_clock=clock)
    ledger1.unlock("deepseek", month_count=2)

    req = [ReservationRequest("deepseek", 10, 50, 5, DEEPSEEK_COST_MICROUSD)]
    r1 = ledger1.reserve_sync(req, paid_monthly_limit_microusd=750_000)
    assert r1["deepseek"].allowed is True

    # Simulate restart with new SearchUsageLedger instance
    ledger2 = SearchUsageLedger(db, wall_clock=clock)
    r2 = ledger2.reserve_sync(req, paid_monthly_limit_microusd=750_000)
    r3 = ledger2.reserve_sync(req, paid_monthly_limit_microusd=750_000)
    r4 = ledger2.reserve_sync(req, paid_monthly_limit_microusd=750_000)
    assert r2["deepseek"].allowed is True
    assert r3["deepseek"].allowed is True
    assert r4["deepseek"].allowed is False
    assert r4["deepseek"].code == "SEARCH_BUDGET_EXHAUSTED"
    assert r4["deepseek"].reason == "monthly_limit"


def test_concurrent_threads_never_exceed_limit(tmp_path):
    db = tmp_path / "usage.sqlite3"
    clock = lambda: _ts(2026, 12, 21, 10, 0)
    ledger = SearchUsageLedger(db, wall_clock=clock)
    ledger.unlock("deepseek", month_count=0)

    def worker(_):
        return ledger.reserve_sync(
            [ReservationRequest("deepseek", 10, 3, 1000, DEEPSEEK_COST_MICROUSD)],
            paid_monthly_limit_microusd=750_000,
        )["deepseek"].allowed

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(worker, range(8)))

    assert sum(outcomes) == 3


def test_concurrent_processes_never_exceed_limit(tmp_path):
    db = tmp_path / "usage.sqlite3"
    ledger = SearchUsageLedger(db)
    ledger.unlock("deepseek", month_count=0)

    code = (
        "import sys; from search_usage import SearchUsageLedger, ReservationRequest; "
        "l = SearchUsageLedger(sys.argv[1]); "
        "ok = sum(1 for _ in range(10) if l.reserve_sync([ReservationRequest('deepseek', 100, 5, 1000, 750)], "
        "paid_monthly_limit_microusd=750_000)['deepseek'].allowed); "
        "print(ok)"
    )
    p1 = subprocess.Popen([sys.executable, "-c", code, str(db)], stdout=subprocess.PIPE, text=True)
    p2 = subprocess.Popen([sys.executable, "-c", code, str(db)], stdout=subprocess.PIPE, text=True)
    out1, _ = p1.communicate(timeout=15)
    out2, _ = p2.communicate(timeout=15)
    assert p1.returncode == 0 and p2.returncode == 0
    assert int(out1.strip()) + int(out2.strip()) == 5


def test_period_rollovers_minute_day_month_and_cost_limit(tmp_path):
    db = tmp_path / "usage.sqlite3"
    now = [_ts(2026, 12, 21, 23, 59, 0)]
    ledger = SearchUsageLedger(db, wall_clock=lambda: now[0])
    ledger.unlock("deepseek", month_count=0)

    # Minute limit = 1, daily = 2, monthly = 10, cost limit = 1500 microusd (2 calls)
    req = [ReservationRequest("deepseek", 1, 2, 10, DEEPSEEK_COST_MICROUSD)]
    assert ledger.reserve_sync(req, paid_monthly_limit_microusd=1500)["deepseek"].allowed is True
    r_min = ledger.reserve_sync(req, paid_monthly_limit_microusd=1500)["deepseek"]
    assert not r_min.allowed and r_min.reason == "minute_limit"

    # Advance into next UTC day (same month)
    now[0] = _ts(2026, 12, 22, 0, 1, 0)
    assert ledger.reserve_sync(req, paid_monthly_limit_microusd=1500)["deepseek"].allowed is True

    # Next minute on same day: hits global monthly USD cost limit (2 * 750 = 1500)
    now[0] = _ts(2026, 12, 22, 0, 2, 0)
    r_cost = ledger.reserve_sync(req, paid_monthly_limit_microusd=1500)["deepseek"]
    assert not r_cost.allowed and r_cost.code == "SEARCH_BUDGET_EXHAUSTED"
    assert r_cost.reason == "monthly_cost_limit"

    # Advance into next UTC month: resets monthly count and cost
    now[0] = _ts(2027, 1, 1, 0, 0, 0)
    assert ledger.reserve_sync(req, paid_monthly_limit_microusd=1500)["deepseek"].allowed is True


def test_clock_rollback_fails_closed_until_caught_up(tmp_path):
    db = tmp_path / "usage.sqlite3"
    now = [_ts(2026, 12, 21, 12, 0, 0)]
    ledger = SearchUsageLedger(db, wall_clock=lambda: now[0])
    ledger.unlock("deepseek", month_count=0)

    req = [ReservationRequest("deepseek", 10, 50, 1000, DEEPSEEK_COST_MICROUSD)]
    assert ledger.reserve_sync(req, paid_monthly_limit_microusd=750_000)["deepseek"].allowed is True

    # Roll back by 400s (> 300s tolerance)
    now[0] -= 400
    r_back = ledger.reserve_sync(req, paid_monthly_limit_microusd=750_000)["deepseek"]
    assert not r_back.allowed
    assert r_back.code == "SEARCH_BUDGET_UNAVAILABLE"
    assert r_back.reason == "clock_rollback"

    # Catch up within tolerance
    now[0] += 200
    assert ledger.reserve_sync(req, paid_monthly_limit_microusd=750_000)["deepseek"].allowed is True


def test_corrupt_or_unwritable_db_fails_closed(tmp_path):
    corrupt = tmp_path / "corrupt.sqlite3"
    corrupt.write_bytes(b"not a sqlite database at all")
    ledger = SearchUsageLedger(corrupt)
    res = ledger.reserve_sync(
        [ReservationRequest("tavily_keyless", 5, 100, 1000, 0)],
        paid_monthly_limit_microusd=750_000,
    )
    assert res["tavily_keyless"].allowed is False
    assert res["tavily_keyless"].code == "SEARCH_BUDGET_UNAVAILABLE"

    # Directory path instead of file triggers OperationalError/OSError -> fail-closed
    dir_path = tmp_path / "adir"
    dir_path.mkdir()
    ledger_dir = SearchUsageLedger(dir_path)
    res_dir = ledger_dir.reserve_sync(
        [ReservationRequest("tavily_keyless", 5, 100, 1000, 0)],
        paid_monthly_limit_microusd=750_000,
    )
    assert res_dir["tavily_keyless"].allowed is False
    assert res_dir["tavily_keyless"].code == "SEARCH_BUDGET_UNAVAILABLE"


def test_cli_status_lock_unlock(tmp_path, capsys):
    db = tmp_path / "cli.sqlite3"
    assert _cli(["--db", str(db), "status"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["state"]["deepseek"]["locked"] is True

    assert _cli(["--db", str(db), "unlock", "deepseek", "--month-count", "12"]) == 0
    capsys.readouterr()

    assert _cli(["--db", str(db), "status"]) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["state"]["deepseek"]["locked"] is False
    month_p = out2["utc_periods"]["month"]
    assert out2["usage"]["deepseek"][month_p]["count"] == 12
    assert out2["usage"]["deepseek"][month_p]["cost_microusd"] == 12 * DEEPSEEK_COST_MICROUSD

    assert _cli(["--db", str(db), "lock", "deepseek"]) == 0
    capsys.readouterr()
    assert _cli(["--db", str(db), "status"]) == 0
    out3 = json.loads(capsys.readouterr().out)
    assert out3["state"]["deepseek"]["locked"] is True


def test_async_reserve_wrapper(tmp_path):
    db = tmp_path / "async.sqlite3"
    ledger = SearchUsageLedger(db)
    res = asyncio.run(
        ledger.reserve(
            [ReservationRequest("parallel_keyless", 5, 100, 1000, 0)],
            paid_monthly_limit_microusd=750_000,
        )
    )
    assert res["parallel_keyless"].allowed is True
