"""Persistent atomic SQLite usage and budget ledger for v0.5.0 search providers.

Provides fail-closed, pre-dispatch reservation across threads and processes using
SQLite ``BEGIN IMMEDIATE`` transactions with ``PRAGMA synchronous = FULL``.
No reservations are ever refunded after commit.
"""
from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import sys
import time
from typing import Callable

DEFAULT_USAGE_DB = "/data/search-usage.sqlite3"
BUSY_TIMEOUT_MS = 2000
MAX_CLOCK_ROLLBACK_SECONDS = 300
DEEPSEEK_COST_MICROUSD = 750
PAID_PROVIDERS = frozenset({"deepseek"})

_CREATE_USAGE_SQL = """
CREATE TABLE IF NOT EXISTS usage (
    provider TEXT NOT NULL,
    period TEXT NOT NULL,
    count INTEGER NOT NULL CHECK (count >= 0),
    cost_microusd INTEGER NOT NULL CHECK (cost_microusd >= 0),
    PRIMARY KEY (provider, period)
)
"""

_CREATE_STATE_SQL = """
CREATE TABLE IF NOT EXISTS state (
    provider TEXT PRIMARY KEY,
    locked INTEGER NOT NULL,
    last_reserved_at INTEGER NOT NULL
)
"""


@dataclass(frozen=True)
class ReservationRequest:
    provider: str
    minute_limit: int
    daily_limit: int
    monthly_limit: int
    cost_microusd: int


@dataclass(frozen=True)
class ReservationDecision:
    provider: str
    allowed: bool
    code: str | None = None
    reason: str | None = None
    cost_microusd: int = 0


def _periods(now_ts: int) -> tuple[str, str, str]:
    dt = datetime.fromtimestamp(now_ts, tz=timezone.utc)
    return (
        f"i:{dt.strftime('%Y-%m-%dT%H:%M')}",
        f"d:{dt.strftime('%Y-%m-%d')}",
        f"m:{dt.strftime('%Y-%m')}",
    )


class SearchUsageLedger:
    """SQLite-backed atomic budget and quota ledger."""

    def __init__(
        self,
        db_path: str | Path = DEFAULT_USAGE_DB,
        *,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.db_path = Path(db_path)
        self._wall_clock = wall_clock

    def _connect(self, *, create_if_missing: bool) -> tuple[sqlite3.Connection, bool]:
        existed = self.db_path.exists()
        if not existed:
            if not create_if_missing:
                raise sqlite3.OperationalError("ledger_missing")
            if self.db_path.parent and str(self.db_path.parent) not in ("", "."):
                self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=BUSY_TIMEOUT_MS / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        try:
            conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
            conn.execute("PRAGMA synchronous = FULL")
            try:
                conn.execute("PRAGMA journal_mode = WAL")
            except sqlite3.Error:
                pass
        except Exception:
            conn.close()
            raise
        return conn, existed

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(_CREATE_USAGE_SQL)
        conn.execute(_CREATE_STATE_SQL)
        # Paid providers start locked on fresh databases until explicitly unlocked.
        for paid in PAID_PROVIDERS:
            conn.execute(
                "INSERT OR IGNORE INTO state(provider, locked, last_reserved_at) VALUES (?, 1, 0)",
                (paid,),
            )

    def _get_count(self, conn: sqlite3.Connection, provider: str, period: str) -> int:
        row = conn.execute(
            "SELECT count FROM usage WHERE provider = ? AND period = ?",
            (provider, period),
        ).fetchone()
        return int(row[0]) if row else 0

    def reserve_sync(
        self,
        requests: list[ReservationRequest],
        *,
        paid_monthly_limit_microusd: int,
    ) -> dict[str, ReservationDecision]:
        """Atomically evaluate and reserve one unit per requested provider."""
        if not requests:
            return {}
        conn: sqlite3.Connection | None = None
        in_tx = False
        try:
            conn, _ = self._connect(create_if_missing=True)
            conn.execute("BEGIN IMMEDIATE")
            in_tx = True
            self._ensure_schema(conn)

            now_ts = int(self._wall_clock())
            minute_p, day_p, month_p = _periods(now_ts)

            # Global monthly paid cost sum so far (updated in-tx as paid providers succeed).
            paid_sum_row = conn.execute(
                "SELECT COALESCE(SUM(cost_microusd), 0) FROM usage WHERE period = ?",
                (month_p,),
            ).fetchone()
            paid_month_microusd = int(paid_sum_row[0]) if paid_sum_row else 0

            decisions: dict[str, ReservationDecision] = {}
            for req in requests:
                state_row = conn.execute(
                    "SELECT locked, last_reserved_at FROM state WHERE provider = ?",
                    (req.provider,),
                ).fetchone()
                if state_row is None:
                    if req.provider in PAID_PROVIDERS or req.cost_microusd > 0:
                        decisions[req.provider] = ReservationDecision(
                            req.provider, False, "SEARCH_BUDGET_UNAVAILABLE", "provider_locked"
                        )
                        continue
                    locked, last_ts = 0, 0
                else:
                    locked, last_ts = int(state_row[0]), int(state_row[1])

                if locked != 0:
                    decisions[req.provider] = ReservationDecision(
                        req.provider, False, "SEARCH_BUDGET_UNAVAILABLE", "provider_locked"
                    )
                    continue

                if last_ts > 0 and now_ts < last_ts - MAX_CLOCK_ROLLBACK_SECONDS:
                    decisions[req.provider] = ReservationDecision(
                        req.provider, False, "SEARCH_BUDGET_UNAVAILABLE", "clock_rollback"
                    )
                    continue

                min_count = self._get_count(conn, req.provider, minute_p)
                if min_count + 1 > req.minute_limit:
                    decisions[req.provider] = ReservationDecision(
                        req.provider, False, "SEARCH_BUDGET_EXHAUSTED", "minute_limit"
                    )
                    continue

                day_count = self._get_count(conn, req.provider, day_p)
                if day_count + 1 > req.daily_limit:
                    decisions[req.provider] = ReservationDecision(
                        req.provider, False, "SEARCH_BUDGET_EXHAUSTED", "daily_limit"
                    )
                    continue

                mon_count = self._get_count(conn, req.provider, month_p)
                if mon_count + 1 > req.monthly_limit:
                    decisions[req.provider] = ReservationDecision(
                        req.provider, False, "SEARCH_BUDGET_EXHAUSTED", "monthly_limit"
                    )
                    continue

                if req.cost_microusd > 0 and paid_month_microusd + req.cost_microusd > paid_monthly_limit_microusd:
                    decisions[req.provider] = ReservationDecision(
                        req.provider, False, "SEARCH_BUDGET_EXHAUSTED", "monthly_cost_limit"
                    )
                    continue

                for period in (minute_p, day_p, month_p):
                    conn.execute(
                        """
                        INSERT INTO usage(provider, period, count, cost_microusd)
                        VALUES (?, ?, 1, ?)
                        ON CONFLICT(provider, period) DO UPDATE SET
                            count = count + 1,
                            cost_microusd = cost_microusd + excluded.cost_microusd
                        """,
                        (req.provider, period, req.cost_microusd),
                    )
                new_last = max(last_ts, now_ts)
                conn.execute(
                    """
                    INSERT INTO state(provider, locked, last_reserved_at)
                    VALUES (?, 0, ?)
                    ON CONFLICT(provider) DO UPDATE SET
                        last_reserved_at = MAX(last_reserved_at, excluded.last_reserved_at)
                    """,
                    (req.provider, new_last),
                )
                if req.cost_microusd > 0:
                    paid_month_microusd += req.cost_microusd
                decisions[req.provider] = ReservationDecision(
                    req.provider, True, cost_microusd=req.cost_microusd
                )

            conn.execute("COMMIT")
            in_tx = False
            return decisions
        except (sqlite3.Error, OSError):
            if conn is not None and in_tx:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            return {
                req.provider: ReservationDecision(
                    req.provider, False, "SEARCH_BUDGET_UNAVAILABLE", "ledger_error"
                )
                for req in requests
            }
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    async def reserve(
        self,
        requests: list[ReservationRequest],
        *,
        paid_monthly_limit_microusd: int,
        timeout: float | None = None,
    ) -> dict[str, ReservationDecision]:
        """Reserve in a worker thread; a timeout refuses the dispatch.

        A thread that finishes after the timeout may still commit. Its
        reservation then stays counted, which is the conservative direction.
        """
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(
                    self.reserve_sync,
                    requests,
                    paid_monthly_limit_microusd=paid_monthly_limit_microusd,
                ),
                timeout,
            )
        except TimeoutError:
            return {
                req.provider: ReservationDecision(
                    req.provider, False, "SEARCH_BUDGET_UNAVAILABLE", "ledger_timeout"
                )
                for req in requests
            }

    def lock(self, provider: str) -> None:
        conn, _ = self._connect(create_if_missing=True)
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._ensure_schema(conn)
            conn.execute(
                """
                INSERT INTO state(provider, locked, last_reserved_at)
                VALUES (?, 1, 0)
                ON CONFLICT(provider) DO UPDATE SET locked = 1
                """,
                (provider,),
            )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _sidecar_paths(self) -> tuple[Path, Path, Path]:
        base = str(self.db_path)
        return self.db_path, Path(base + "-wal"), Path(base + "-shm")

    def _quarantine_ledger(self) -> list[str]:
        """Move damaged or unwritable ledger files (main, -wal, -shm) aside.

        Raises RuntimeError if any target is a symlink or cannot be moved aside.
        """
        tag = f"quarantine-{int(self._wall_clock())}-{os.getpid()}"
        moved: list[str] = []
        paths = self._sidecar_paths()
        for path in paths:
            if path.is_symlink():
                raise RuntimeError("restore_lock_failed: symlink ledger rejected")
        for path in paths:
            if not path.exists():
                continue
            target = path.with_name(f"{path.name}.{tag}")
            counter = 1
            while target.exists() or target.is_symlink():
                target = path.with_name(f"{path.name}.{tag}-{counter}")
                counter += 1
            try:
                os.replace(path, target)
            except OSError as exc:
                raise RuntimeError("restore_lock_failed: unable to quarantine ledger") from exc
            moved.append(target.name)
        for path in paths:
            if path.exists() or path.is_symlink():
                raise RuntimeError("restore_lock_failed: ledger still present after quarantine")
        return moved

    def restore_lock(self, providers: tuple[str, ...] = ("deepseek",)) -> dict:
        """Fail-closed post-restore lock for paid (and optionally keyless) providers.

        R1/R2: Always locks paid providers regardless of backup state.
        R3: If locking fails or the ledger is corrupt/unwritable, quarantines
        the ledger together with -wal and -shm so a missing file starts locked.
        If quarantine also fails, raises RuntimeError so CK must not start.
        """
        targets = tuple(sorted(set(providers) | set(PAID_PROVIDERS)))
        db_path, wal_path, shm_path = self._sidecar_paths()
        for path in (db_path, wal_path, shm_path):
            if path.is_symlink():
                raise RuntimeError("restore_lock_failed: symlink ledger rejected")

        if not db_path.exists():
            quarantined: list[str] = []
            if wal_path.exists() or shm_path.exists():
                quarantined = self._quarantine_ledger()
            conn: sqlite3.Connection | None = None
            try:
                conn, _ = self._connect(create_if_missing=True)
                conn.execute("BEGIN IMMEDIATE")
                self._ensure_schema(conn)
                for prov in targets:
                    conn.execute(
                        """
                        INSERT INTO state(provider, locked, last_reserved_at)
                        VALUES (?, 1, 0)
                        ON CONFLICT(provider) DO UPDATE SET locked = 1
                        """,
                        (prov,),
                    )
                conn.execute("COMMIT")
                try:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.Error:
                    pass
                return {
                    "action": "initialized_locked",
                    "providers": list(targets),
                    "locked": True,
                    "quarantined": quarantined,
                }
            except (sqlite3.Error, OSError) as exc:
                if conn is not None:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise RuntimeError("restore_lock_failed: unable to initialize locked ledger") from exc
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except sqlite3.Error:
                        pass

        conn = None
        in_tx = False
        try:
            conn, _ = self._connect(create_if_missing=False)
            conn.execute("BEGIN IMMEDIATE")
            in_tx = True
            check_rows = conn.execute("PRAGMA quick_check").fetchall()
            if check_rows != [("ok",)]:
                raise sqlite3.DatabaseError("quick_check_failed")
            self._ensure_schema(conn)
            for prov in targets:
                conn.execute(
                    """
                    INSERT INTO state(provider, locked, last_reserved_at)
                    VALUES (?, 1, 0)
                    ON CONFLICT(provider) DO UPDATE SET locked = 1
                    """,
                    (prov,),
                )
            conn.execute("COMMIT")
            in_tx = False
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            for prov in targets:
                row = conn.execute(
                    "SELECT locked FROM state WHERE provider = ?",
                    (prov,),
                ).fetchone()
                if not row or int(row[0]) != 1:
                    raise sqlite3.DatabaseError("lock_verification_failed")
            return {
                "action": "locked",
                "providers": list(targets),
                "locked": True,
                "quarantined": [],
            }
        except (sqlite3.Error, OSError):
            if conn is not None:
                if in_tx:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
                conn = None
            moved = self._quarantine_ledger()
            return {
                "action": "quarantined",
                "providers": list(targets),
                "locked": True,
                "quarantined": moved,
            }
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def unlock(self, provider: str, *, month_count: int, cost_per_request_microusd: int | None = None) -> int:
        """Unlock after operator verification; return the effective month count.

        A higher local count is never lowered. The clock marker is set to the
        current time, so a corrected forward clock jump does not block forever.
        """
        if month_count < 0:
            raise ValueError("month_count must be >= 0")
        unit_cost = (
            cost_per_request_microusd
            if cost_per_request_microusd is not None
            else (DEEPSEEK_COST_MICROUSD if provider in PAID_PROVIDERS else 0)
        )
        now_ts = int(self._wall_clock())
        _, _, month_p = _periods(now_ts)
        conn, _ = self._connect(create_if_missing=True)
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._ensure_schema(conn)
            conn.execute(
                """
                INSERT INTO usage(provider, period, count, cost_microusd)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(provider, period) DO UPDATE SET
                    count = MAX(count, excluded.count),
                    cost_microusd = MAX(cost_microusd, excluded.cost_microusd)
                """,
                (provider, month_p, month_count, month_count * unit_cost),
            )
            conn.execute(
                """
                INSERT INTO state(provider, locked, last_reserved_at)
                VALUES (?, 0, ?)
                ON CONFLICT(provider) DO UPDATE SET
                    locked = 0,
                    last_reserved_at = excluded.last_reserved_at
                """,
                (provider, now_ts),
            )
            effective = self._get_count(conn, provider, month_p)
            conn.execute("COMMIT")
            return effective
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def status(self) -> dict:
        now_ts = int(self._wall_clock())
        minute_p, day_p, month_p = _periods(now_ts)
        conn, _ = self._connect(create_if_missing=True)
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._ensure_schema(conn)
            conn.execute("COMMIT")
            states = {
                row[0]: {"locked": bool(row[1]), "last_reserved_at": int(row[2])}
                for row in conn.execute("SELECT provider, locked, last_reserved_at FROM state").fetchall()
            }
            periods_data: dict[str, dict[str, dict[str, int]]] = {}
            for row in conn.execute(
                "SELECT provider, period, count, cost_microusd FROM usage WHERE period IN (?, ?, ?)",
                (minute_p, day_p, month_p),
            ).fetchall():
                prov, per, cnt, cost = row
                periods_data.setdefault(prov, {})[per] = {
                    "count": int(cnt),
                    "cost_microusd": int(cost),
                }
            return {
                "database": str(self.db_path),
                "utc_periods": {"minute": minute_p, "day": day_p, "month": month_p},
                "state": states,
                "usage": periods_data,
            }
        finally:
            conn.close()


def _cli(argv: list[str] | None = None) -> int:
    import json

    parser = argparse.ArgumentParser(description="CK MCP search usage ledger administration")
    parser.add_argument(
        "--db",
        default=os.getenv("SEARCH_USAGE_DATABASE", DEFAULT_USAGE_DB),
        help="Path to search-usage SQLite database",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="Show current ledger state and period counters")

    lock_p = sub.add_parser("lock", help="Lock a provider in the ledger")
    lock_p.add_argument("provider", choices=["deepseek", "tavily_keyless", "parallel_keyless"])

    rlock_p = sub.add_parser(
        "restore-lock",
        help="Fail-closed post-restore lock (always locks deepseek; quarantines damaged ledger)",
    )
    rlock_p.add_argument(
        "providers",
        nargs="*",
        choices=["deepseek", "tavily_keyless", "parallel_keyless"],
    )

    unlock_p = sub.add_parser("unlock", help="Unlock a provider with verified month count")
    unlock_p.add_argument("provider", choices=["deepseek", "tavily_keyless", "parallel_keyless"])
    unlock_p.add_argument("--month-count", type=int, required=True, help="Verified current UTC month count")

    args = parser.parse_args(argv)
    ledger = SearchUsageLedger(args.db)
    if args.command == "status":
        print(json.dumps(ledger.status(), indent=2))
        return 0
    if args.command == "lock":
        ledger.lock(args.provider)
        print(json.dumps({"provider": args.provider, "locked": True}))
        return 0
    if args.command == "restore-lock":
        try:
            result = ledger.restore_lock(tuple(args.providers) if args.providers else ("deepseek",))
        except RuntimeError as exc:
            print(json.dumps({"error": str(exc)}), file=sys.stderr)
            return 1
        print(json.dumps(result))
        return 0
    if args.command == "unlock":
        effective = ledger.unlock(args.provider, month_count=args.month_count)
        print(json.dumps({"provider": args.provider, "locked": False, "month_count": effective}))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(_cli())
