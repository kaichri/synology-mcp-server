"""E8 NAS administration tests for v0.5.0 multi-provider search and M4-02 restore lock."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tarfile
from types import SimpleNamespace

import pytest

from test_nas_deployment import cli, container, control, ops, packet, system  # noqa: F401
from test_nas_precheck import CK, ck, engine  # noqa: F401

resources = cli.resources
DS_KEY_CONTENT = "sk-deepseek-secret-canary-must-never-appear-998877"
VALID_HASH = "a" * 64


@pytest.mark.parametrize("env", [
    {"SEARCH_MULTI_ENABLED": "true"},
    {"SEARCH_MULTI_ENABLED": "false"},
    {"SEARCH_AGGREGATION_ENABLED": "true"},
    {"SEARCH_AGGREGATION_ENABLED": "false"},
    {"SEARCH_PROVIDER_GRANTS": ""},
    {"SEARCH_PROVIDER_GRANTS": f"deepseek:{VALID_HASH}"},
    {"SEARCH_PROVIDER_GRANTS": f"deepseek:{VALID_HASH},tavily_keyless:{VALID_HASH}"},
    {"SEARCH_AUTO_FALLBACKS": ""},
    {"SEARCH_AUTO_FALLBACKS": "tavily_keyless"},
    {"SEARCH_AUTO_FALLBACKS": "parallel_keyless"},
    {"DEEPSEEK_SEARCH_API_KEY_FILE": "/run/secrets/deepseek_search_api_key"},
    {"DEEPSEEK_SEARCH_DAILY_LIMIT": "50"},
    {"DEEPSEEK_SEARCH_DAILY_LIMIT": 100},
    {"DEEPSEEK_SEARCH_MONTHLY_LIMIT": "1000"},
    {"DEEPSEEK_SEARCH_MONTHLY_LIMIT": 3000},
    {"SEARCH_PAID_MONTHLY_LIMIT_USD": "0.75"},
    {"SEARCH_PAID_MONTHLY_LIMIT_USD": "2.25"},
    {"SEARCH_USAGE_DATABASE": "/data/search-usage.sqlite3"},
])
def test_e8_valid_ck_search_settings_accepted(env):
    resources.validate_overlay("ck-mcp", {"environment": env})


@pytest.mark.parametrize("env", [
    {"SEARCH_MULTI_ENABLED": "yes"},
    {"SEARCH_AGGREGATION_ENABLED": "1"},
    {"SEARCH_PROVIDER_GRANTS": "deepseek:not-a-hash"},
    {"SEARCH_PROVIDER_GRANTS": f"exa_direct:{VALID_HASH}"},
    {"SEARCH_PROVIDER_GRANTS": f"deepseek:{VALID_HASH},deepseek:{VALID_HASH}"},
    {"SEARCH_AUTO_FALLBACKS": "deepseek"},
    {"SEARCH_AUTO_FALLBACKS": "tavily_keyless,parallel_keyless"},
    {"DEEPSEEK_SEARCH_API_KEY_FILE": "/run/secrets/other_key"},
    {"DEEPSEEK_SEARCH_API_KEY_FILE": "/etc/shadow"},
    {"DEEPSEEK_SEARCH_DAILY_LIMIT": "0"},
    {"DEEPSEEK_SEARCH_DAILY_LIMIT": "101"},
    {"DEEPSEEK_SEARCH_MONTHLY_LIMIT": "3001"},
    {"SEARCH_PAID_MONTHLY_LIMIT_USD": "0"},
    {"SEARCH_PAID_MONTHLY_LIMIT_USD": "2.26"},
    {"SEARCH_USAGE_DATABASE": "/tmp/evil.sqlite3"},
])
def test_e8_invalid_ck_search_settings_rejected(env):
    with pytest.raises(ops.Rejected):
        resources.validate_overlay("ck-mcp", {"environment": env})


def test_e8_context_requires_all_four_v050_search_modules(system):
    base_files = {"server.py": "eA==", "requirements.txt": "eA=="}
    with pytest.raises(ops.Rejected, match="incomplete source"):
        ops.context("ck-mcp", {"revision": "a" * 40, "files": base_files})

    full_files = dict(
        base_files,
        **{
            "search_usage.py": "eA==",
            "search_providers.py": "eA==",
            "search_router.py": "eA==",
            "search_merge.py": "eA==",
            "openportfolio_client.py": "eA==",
        },
    )
    archive = ops.context("ck-mcp", {"revision": "a" * 40, "files": full_files})
    assert archive


def test_e8_deepseek_key_mount_is_readonly_plan_bound_and_never_leaks_secret(ck, monkeypatch):
    calls = []
    engine(ck, monkeypatch, calls)
    ds_file = ck.execute.parent / "deepseek_search_api_key"
    ds_file.write_text(DS_KEY_CONTENT)
    ck.meta[str(ds_file)] = dict(ino=42, mode=0o100600)

    status = control.run("status", b"")
    assert DS_KEY_CONTENT not in ops.encode(status).decode()
    assert status["services"]["ck-mcp"]["deepseek_key"]["present"] is True
    assert status["services"]["ck-mcp"]["deepseek_key"]["mounted"] is False

    profile = {"environment": {"DEEPSEEK_SEARCH_API_KEY_FILE": "/run/secrets/deepseek_search_api_key"}}
    control.run("configure", packet("configure", "ck-mcp", profile))
    item = ck.items[CK]
    assert "DEEPSEEK_SEARCH_API_KEY_FILE=/run/secrets/deepseek_search_api_key" in item["Config"]["Env"]
    assert any(
        m["Destination"] == "/run/secrets/deepseek_search_api_key" and m["RW"] is False
        for m in item["Mounts"]
    )
    status_after = control.run("status", b"")
    assert status_after["services"]["ck-mcp"]["deepseek_key"]["mounted"] is True
    assert status_after["services"]["ck-mcp"]["mounts_match"] is True


def test_m4_02_nas_restore_locks_unlocked_search_ledger_before_complete(system, tmp_path):
    """R1/R2: nas restore of a ck-mcp backup containing an unlocked ledger locks deepseek before complete."""
    backup_id = "b" * 64
    backup_dir = ops.DATA / backup_id
    backup_dir.mkdir(parents=True)

    # Create a synthetic unlocked search-usage.sqlite3 inside a tar archive
    src_data = tmp_path / "src_data"
    src_data.mkdir()
    db_file = src_data / "search-usage.sqlite3"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE state (provider TEXT PRIMARY KEY, locked INTEGER NOT NULL, last_reserved_at INTEGER NOT NULL)")
    conn.execute("CREATE TABLE usage (provider TEXT NOT NULL, period TEXT NOT NULL, count INTEGER NOT NULL, cost_microusd INTEGER NOT NULL, PRIMARY KEY (provider, period))")
    conn.execute("INSERT INTO state VALUES ('deepseek', 0, 1798000000)")
    conn.execute("INSERT INTO usage VALUES ('deepseek', 'm:2026-12', 4, 3000)")
    conn.commit()
    conn.close()

    tar_path = backup_dir / "ck-data.tar"
    with tarfile.open(str(tar_path), "w") as tf:
        tf.add(str(db_file), arcname="data/search-usage.sqlite3")

    digest_val = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    manifest = {"services": ["ck-mcp", "worker-mcp"], "archives": {"ck-data.tar": digest_val}}
    (backup_dir / "verified.json").write_bytes(ops.encode(manifest))

    launcher = SimpleNamespace(digest=lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest())
    op_id = "c" * 64
    resources.restore("ck-mcp", backup_id, op_id, launcher)

    restored_root = ops.DATA / ("restore-" + op_id)
    assert (restored_root / "complete").exists()
    restored_db = restored_root / "ck-data" / "data" / "search-usage.sqlite3"
    conn2 = sqlite3.connect(str(restored_db))
    row = conn2.execute("SELECT locked FROM state WHERE provider = 'deepseek'").fetchone()
    conn2.close()
    assert row == (1,)


def test_m4_02_nas_restore_quarantines_corrupt_ledger_before_complete(system, tmp_path):
    """R3: Corrupt search-usage.sqlite3 in backup is quarantined during restore."""
    backup_id = "d" * 64
    backup_dir = ops.DATA / backup_id
    backup_dir.mkdir(parents=True)

    src_data = tmp_path / "corrupt_data"
    src_data.mkdir()
    bad_db = src_data / "search-usage.sqlite3"
    bad_db.write_bytes(b"corrupt-sqlite-header" * 16)

    tar_path = backup_dir / "ck-data.tar"
    with tarfile.open(str(tar_path), "w") as tf:
        tf.add(str(bad_db), arcname="data/search-usage.sqlite3")

    digest_val = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    manifest = {"services": ["ck-mcp", "worker-mcp"], "archives": {"ck-data.tar": digest_val}}
    (backup_dir / "verified.json").write_bytes(ops.encode(manifest))

    launcher = SimpleNamespace(digest=lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest())
    op_id = "e" * 64
    resources.restore("ck-mcp", backup_id, op_id, launcher)

    restored_root = ops.DATA / ("restore-" + op_id)
    assert (restored_root / "complete").exists()
    restored_db = restored_root / "ck-data" / "data" / "search-usage.sqlite3"
    assert not restored_db.exists()
    assert (restored_root / "ck-data" / "data" / "search-usage.sqlite3.quarantine-restore").exists()


def test_e8_search_ledger_lock_and_unlock_run_unprivileged_without_network(ck, monkeypatch):
    """R1/R7: Ledger lock and unlock run as separate approved actions via unprivileged one-shot container."""
    docker_calls = []

    def fake_docker(*args, **kwargs):
        docker_calls.append(args)
        if args[0] == "run":
            return json.dumps({"locked": True})
        return ""

    monkeypatch.setattr(ops, "docker", fake_docker)
    control.run(
        "search-ledger-lock",
        packet("search-ledger-lock", "ck-mcp", {"mode": "restore-lock", "providers": ["deepseek"]}),
    )
    run_call = next(c for c in docker_calls if c[0] == "run")
    assert "--network" in run_call and "none" in run_call
    assert "--read-only" in run_call
    assert "--user" in run_call and "10001:10001" in run_call
    assert "restore-lock" in run_call

    docker_calls.clear()
    control.run(
        "search-ledger-unlock",
        packet("search-ledger-unlock", "ck-mcp", {"provider": "deepseek", "month_count": 12}),
    )
    unlock_call = next(c for c in docker_calls if c[0] == "run")
    assert "unlock" in unlock_call and "--month-count" in unlock_call and "12" in unlock_call


def test_e8_search_ledger_actions_rejected_for_other_services(ck):
    with pytest.raises(ops.Rejected, match="CK MCP only"):
        control.run(
            "search-ledger-unlock",
            packet("search-ledger-unlock", "worker-mcp", {"provider": "deepseek", "month_count": 0}),
        )
