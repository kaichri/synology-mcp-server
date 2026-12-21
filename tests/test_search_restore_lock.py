"""Isolated synthetic tests for M4-02 / R1-R8 search ledger restore lock."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys

import pytest

import search_usage as su

DEEPSEEK_REQ = [
    su.ReservationRequest(
        provider="deepseek",
        minute_limit=10,
        daily_limit=50,
        monthly_limit=1000,
        cost_microusd=su.DEEPSEEK_COST_MICROUSD,
    )
]
PAID_LIMIT = 750_000


def _make_unlocked_ledger(db_path: Path, *, reservations: int = 3, now: float = 1_798_000_000.0) -> None:
    ledger = su.SearchUsageLedger(db_path, wall_clock=lambda: now)
    ledger.unlock("deepseek", month_count=0)
    for _ in range(reservations):
        dec = ledger.reserve_sync(DEEPSEEK_REQ, paid_monthly_limit_microusd=PAID_LIMIT)["deepseek"]
        assert dec.allowed


def test_r1_r2_backup_of_unlocked_ledger_is_locked_on_restore(tmp_path):
    """Backup containing unlocked DeepSeek is always locked before CK can reserve."""
    live = tmp_path / "live.sqlite3"
    _make_unlocked_ledger(live, reservations=4)
    restored = tmp_path / "restored.sqlite3"
    shutil.copy2(live, restored)

    ledger = su.SearchUsageLedger(restored, wall_clock=lambda: 1_798_000_000.0)
    result = ledger.restore_lock()
    assert result["action"] == "locked"
    assert result["locked"] is True
    assert "deepseek" in result["providers"]

    # Paid call is refused before operator unlock
    dec = ledger.reserve_sync(DEEPSEEK_REQ, paid_monthly_limit_microusd=PAID_LIMIT)["deepseek"]
    assert not dec.allowed
    assert dec.code == "SEARCH_BUDGET_UNAVAILABLE"
    assert dec.reason == "provider_locked"


def test_r2_already_locked_backup_stays_locked(tmp_path):
    """Already-locked backup remains locked and counts are preserved."""
    live = tmp_path / "live.sqlite3"
    _make_unlocked_ledger(live, reservations=2)
    su.SearchUsageLedger(live, wall_clock=lambda: 1_798_000_000.0).lock("deepseek")

    restored = tmp_path / "restored.sqlite3"
    shutil.copy2(live, restored)
    ledger = su.SearchUsageLedger(restored, wall_clock=lambda: 1_798_000_000.0)
    result = ledger.restore_lock()
    assert result["action"] == "locked"
    status = ledger.status()
    assert status["state"]["deepseek"]["locked"] is True
    assert status["usage"]["deepseek"][status["utc_periods"]["month"]]["count"] == 2


def test_r4_older_ledger_restore_with_conservative_month_count_and_no_lowering(tmp_path):
    """Restoring an older ledger requires conservative --month-count and never lowers higher local count."""
    now = 1_798_000_000.0
    restored = tmp_path / "older.sqlite3"
    _make_unlocked_ledger(restored, reservations=5, now=now)

    ledger = su.SearchUsageLedger(restored, wall_clock=lambda: now)
    ledger.restore_lock()

    # Operator determines actual UTC month usage including post-backup spend is 18
    effective = ledger.unlock("deepseek", month_count=18)
    assert effective == 18
    status = ledger.status()
    month_p = status["utc_periods"]["month"]
    assert status["usage"]["deepseek"][month_p]["count"] == 18
    assert status["usage"]["deepseek"][month_p]["cost_microusd"] == 18 * su.DEEPSEEK_COST_MICROUSD
    assert status["state"]["deepseek"]["locked"] is False

    # Subsequent unlock with a lower value MUST NOT reduce the recorded count
    effective_after = ledger.unlock("deepseek", month_count=7)
    assert effective_after == 18
    assert ledger.status()["usage"]["deepseek"][month_p]["count"] == 18


def test_r3_missing_ledger_starts_locked(tmp_path):
    """Missing ledger file initializes locked; stale sidecars are quarantined."""
    db_path = tmp_path / "missing.sqlite3"
    wal = Path(str(db_path) + "-wal")
    shm = Path(str(db_path) + "-shm")
    wal.write_bytes(b"stale-wal")
    shm.write_bytes(b"stale-shm")

    ledger = su.SearchUsageLedger(db_path, wall_clock=lambda: 1_798_000_000.0)
    result = ledger.restore_lock()
    assert result["action"] == "initialized_locked"
    assert len(result["quarantined"]) == 2
    assert not wal.exists() or wal.stat().st_size != len(b"stale-wal")

    dec = ledger.reserve_sync(DEEPSEEK_REQ, paid_monthly_limit_microusd=PAID_LIMIT)["deepseek"]
    assert not dec.allowed
    assert dec.reason == "provider_locked"


def test_r3_corrupt_ledger_and_sidecars_are_quarantined_and_start_locked(tmp_path):
    """Damaged SQLite ledger plus -wal and -shm are moved aside; fresh start is locked."""
    db_path = tmp_path / "corrupt.sqlite3"
    wal = Path(str(db_path) + "-wal")
    shm = Path(str(db_path) + "-shm")
    db_path.write_bytes(b"not a valid sqlite database at all" * 20)
    wal.write_bytes(b"corrupt-wal")
    shm.write_bytes(b"corrupt-shm")

    ledger = su.SearchUsageLedger(db_path, wall_clock=lambda: 1_798_000_000.0)
    result = ledger.restore_lock()
    assert result["action"] == "quarantined"
    assert result["locked"] is True
    assert any(name.startswith("corrupt.sqlite3.quarantine-") for name in result["quarantined"])
    assert not db_path.exists()
    assert not wal.exists()
    assert not shm.exists()

    # Subsequent access creates a fresh DB with DeepSeek locked (fail-closed)
    dec = ledger.reserve_sync(DEEPSEEK_REQ, paid_monthly_limit_microusd=PAID_LIMIT)["deepseek"]
    assert not dec.allowed
    assert dec.code == "SEARCH_BUDGET_UNAVAILABLE"
    assert dec.reason == "provider_locked"


def test_lock_persists_across_restarts(tmp_path):
    """Lock survives fresh SearchUsageLedger instances and separate subprocesses."""
    db_path = tmp_path / "restart.sqlite3"
    _make_unlocked_ledger(db_path, reservations=3)

    proc = subprocess.run(
        [sys.executable, str(Path(su.__file__).resolve()), "--db", str(db_path), "restore-lock"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["locked"] is True

    # Simulate container restart via fresh subprocess status check and fresh ledger instance
    proc2 = subprocess.run(
        [sys.executable, str(Path(su.__file__).resolve()), "--db", str(db_path), "status"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0, proc2.stderr
    status = json.loads(proc2.stdout)
    assert status["state"]["deepseek"]["locked"] is True

    fresh = su.SearchUsageLedger(db_path, wall_clock=lambda: 1_798_000_000.0)
    dec = fresh.reserve_sync(DEEPSEEK_REQ, paid_monthly_limit_microusd=PAID_LIMIT)["deepseek"]
    assert not dec.allowed
    assert dec.reason == "provider_locked"


def test_aborted_restore_or_interrupted_lock_fails_closed(tmp_path, monkeypatch):
    """If restore_lock is interrupted before commit, it fails closed or quarantines."""
    db_path = tmp_path / "abort.sqlite3"
    _make_unlocked_ledger(db_path, reservations=2)
    ledger = su.SearchUsageLedger(db_path, wall_clock=lambda: 1_798_000_000.0)

    def fail_connect(*args, **kwargs):
        raise sqlite3.OperationalError("simulated_interruption")

    monkeypatch.setattr(ledger, "_connect", fail_connect)
    # Lock fails -> quarantine moves the unlocked file aside so CK starts with missing (=locked) DB
    result = ledger.restore_lock()
    assert result["action"] == "quarantined"
    assert not db_path.exists()

    # Fresh ledger instance starts locked
    fresh = su.SearchUsageLedger(db_path, wall_clock=lambda: 1_798_000_000.0)
    assert fresh.status()["state"]["deepseek"]["locked"] is True


def test_lock_and_quarantine_both_fail_raises_error_blocking_start(tmp_path, monkeypatch):
    """R3: If both locking and quarantining fail, restore_lock raises and CLI exits non-zero."""
    db_path = tmp_path / "unwritable.sqlite3"
    _make_unlocked_ledger(db_path, reservations=1)
    ledger = su.SearchUsageLedger(db_path, wall_clock=lambda: 1_798_000_000.0)

    def fail_connect(*args, **kwargs):
        raise sqlite3.OperationalError("readonly_database")

    def fail_replace(src, dst):
        raise PermissionError("readonly_directory")

    monkeypatch.setattr(ledger, "_connect", fail_connect)
    monkeypatch.setattr(os, "replace", fail_replace)

    with pytest.raises(RuntimeError, match="restore_lock_failed"):
        ledger.restore_lock()


def test_unknown_usage_stays_fail_closed_until_explicit_operator_unlock(tmp_path):
    """R5/R7: Without explicit operator unlock, DeepSeek stays blocked even in a later day/month."""
    day1 = 1_798_000_000.0
    next_month = day1 + 40 * 86400
    db_path = tmp_path / "unknown.sqlite3"
    _make_unlocked_ledger(db_path, reservations=1, now=day1)

    ledger = su.SearchUsageLedger(db_path, wall_clock=lambda: day1)
    ledger.restore_lock()

    # Even next UTC month, DeepSeek stays locked until operator explicitly unlocks
    later = su.SearchUsageLedger(db_path, wall_clock=lambda: next_month)
    dec = later.reserve_sync(DEEPSEEK_REQ, paid_monthly_limit_microusd=PAID_LIMIT)["deepseek"]
    assert not dec.allowed
    assert dec.reason == "provider_locked"

    # Explicit operator approval unlocks and allows reservation
    effective = later.unlock("deepseek", month_count=0)
    assert effective == 0
    dec2 = later.reserve_sync(DEEPSEEK_REQ, paid_monthly_limit_microusd=PAID_LIMIT)["deepseek"]
    assert dec2.allowed


def test_restore_lock_can_also_lock_keyless_providers_for_release(tmp_path):
    """Release hardening: restore-lock can lock deepseek + keyless providers together."""
    db_path = tmp_path / "release.sqlite3"
    rc = su._cli(["--db", str(db_path), "restore-lock", "deepseek", "tavily_keyless", "parallel_keyless"])
    assert rc == 0
    status = su.SearchUsageLedger(db_path).status()
    for name in ("deepseek", "tavily_keyless", "parallel_keyless"):
        assert status["state"][name]["locked"] is True
