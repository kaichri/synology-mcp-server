"""The central rollback must convert the schema 3 worker ledger before the
schema 2 predecessor starts, and must refuse to continue if conversion fails."""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1] / "nas-admin"
sys.path.insert(0, str(ROOT))
import local_cli as cli

ops = cli.ops
# Schema 2 predecessor without the downgrade contract.
OLD = {"Config": {"Labels": {}}}


def worker_container(**overrides):
    item = {
        "Id": "c" * 64,
        "Image": "sha256:" + "a" * 64,
        "Config": {
            "User": "10001:10001",
            "Labels": {"worker-mcp.ledger-downgrade": "3-to-2"},
            "Env": ["WORKER_DB_PATH=/data/worker.sqlite3"],
        },
        "Mounts": [{"Type": "volume", "Source": "worker-mcp_worker-mcp-data",
                    "Destination": "/data", "RW": True}],
    }
    item.update(overrides)
    return item


def test_worker_rollback_runs_offline_downgrade_with_volume_and_contract(monkeypatch):
    calls = []

    def fake_docker(*args, timeout=30, data=b""):
        calls.append(args)
        return "schema_version=2 changed=true backup=/data/worker.sqlite3.schema3-1.backup"

    monkeypatch.setattr(ops, "docker", fake_docker)
    result = ops.downgrade_worker_ledger(worker_container(), OLD)
    assert "schema_version=2" in result
    assert len(calls) == 1
    args = calls[0]
    assert args[:2] == ("run", "--rm")
    assert "--network" in args and args[args.index("--network") + 1] == "none"
    assert "--read-only" in args
    assert args[args.index("--security-opt") + 1] == "no-new-privileges"
    assert args[args.index("--user") + 1] == "10001:10001"
    assert "--volume" in args and args[args.index("--volume") + 1] == "worker-mcp_worker-mcp-data:/data"
    assert args[-2:] == ("downgrade", "/data/worker.sqlite3")
    assert any("sha256:" in arg for arg in args)


def test_worker_rollback_keeps_custom_database_path_and_rejects_escape(monkeypatch):
    calls = []
    monkeypatch.setattr(ops, "docker", lambda *a, **k: calls.append(a) or "ok")
    env = ["WORKER_DB_PATH=/data/alt.sqlite3"]
    item = worker_container(Config=dict(worker_container()["Config"], Env=env))
    ops.downgrade_worker_ledger(item, OLD)
    assert calls[0][-2:] == ("downgrade", "/data/alt.sqlite3")
    bad = worker_container(Config=dict(worker_container()["Config"], Env=["WORKER_DB_PATH=/etc/passwd"]))
    with pytest.raises(ops.Rejected):
        ops.downgrade_worker_ledger(bad, OLD)
    assert len(calls) == 1


def test_worker_rollback_requires_supported_contract_or_old_label_absent(monkeypatch):
    calls = []
    monkeypatch.setattr(ops, "docker", lambda *a, **k: calls.append(a) or "ok")
    old = worker_container()
    old["Config"] = dict(old["Config"], Labels={})
    assert ops.downgrade_worker_ledger(old, OLD) is None
    assert calls == []
    unsupported = worker_container()
    unsupported["Config"] = dict(unsupported["Config"],
                                 Labels={"worker-mcp.ledger-downgrade": "9-to-2"})
    with pytest.raises(ops.Rejected):
        ops.downgrade_worker_ledger(unsupported, OLD)


def test_rollback_order_stop_downgrade_rename_start_and_abort_on_failure(monkeypatch):
    events = []

    def fake_docker(*args, timeout=30, data=b""):
        events.append(args)
        if args and args[0] == "run":
            raise RuntimeError("downgrade failed")
        return ""

    monkeypatch.setattr(ops, "docker", fake_docker)
    current = worker_container()
    previous = {"Id": "p" * 64, "Image": "sha256:" + "b" * 64} | OLD
    release = SimpleNamespace(healthy=lambda *a, **k: events.append(("healthy",)))

    with pytest.raises(RuntimeError):
        ops.rollback("worker-mcp", previous, current, release, lambda container: events.append(("checkpoint", container)))
    assert [e[0] for e in events[:3]] == ["stop", "run"]
    assert not any(e[0] in ("rename", "start") for e in events)
    assert not any(e[0] == "healthy" for e in events)

    # Without the downgrade contract label the same order proceeds to start.
    events.clear()
    monkeypatch.setattr(ops, "docker", lambda *a, **k: events.append(a) or "")
    old_current = worker_container()
    old_current["Config"] = dict(old_current["Config"], Labels={})
    ops.rollback("worker-mcp", previous, old_current, release, lambda container: events.append(("checkpoint", container)))
    assert [e[0] for e in events if isinstance(e, tuple) and e and isinstance(e[0], str)] == [
        "stop", "rename", "rename", "checkpoint", "start", "healthy"]
