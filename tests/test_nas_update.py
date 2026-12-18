"""Exercise the hash-approved NAS administration update and its rollback."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1] / "nas-admin"
SPEC = importlib.util.spec_from_file_location("nas_update", ROOT / "install" / "update.py")
update = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(update)

NAMES = ("control.py", "operations.py", "resources.py", "backup.py", "release.py",
         "ck-mcp.Dockerfile", "worker-mcp.Dockerfile", "openportfolio.Dockerfile")


def digest(value):
    return hashlib.sha256(value).hexdigest()


def status(artifacts=None):
    ids = {"ck-mcp": "a" * 64, "worker-mcp": "b" * 64, "openclaw": "c" * 64}
    return {
        "qualified": True, "integrity": True, "pending": None, "installation": "installation",
        "services": {
            name: {"managed": True, "mounts_match": True,
                   "current": {"id": ids[name], "status": "running"}}
            for name in ("ck-mcp", "worker-mcp", "openclaw")
        },
        **({"artifacts": artifacts} if artifacts is not None else {}),
    }


@pytest.fixture
def environment(tmp_path, monkeypatch):
    base = tmp_path / "base"
    data = tmp_path / "data"
    base.mkdir()
    data.mkdir()
    old = {name: ("old-" + name).encode() for name in NAMES}
    new = {name: ("new-" + name).encode() for name in NAMES}
    for name, value in old.items():
        (base / name).write_bytes(value)
    policy = tmp_path / "policy"
    policy.write_text(
        'operator ALL=(root) NOPASSWD: NOSETENV: %s ""\n' % (base / "read") +
        'operator ALL=(root) NOPASSWD: NOSETENV: %s ""\n' % (base / "write"))
    baseline = {
        "platform": "platform", "installation": "installation",
        # Install-time IDs; a later deploy legitimately moves state.current.
        "containers": {"ck-mcp": "old-ck-mcp", "worker-mcp": "old-worker-mcp",
                       "openclaw": "old-openclaw"},
        "mounts": {}, "files": {name: digest(value) for name, value in old.items()},
    }
    (base / "baseline.json").write_bytes(update.encode(baseline))
    monkeypatch.setattr(update, "BASE", base)
    monkeypatch.setattr(update, "DATA", data)
    monkeypatch.setattr(update, "POLICY", policy)
    monkeypatch.setattr(update, "is_root", lambda: True)
    monkeypatch.setattr(update, "account", lambda user: SimpleNamespace(pw_uid=1000, pw_gid=1000))
    monkeypatch.setattr(update, "acquire_locks", lambda: [])
    monkeypatch.setattr(update, "write_selftest", lambda user: None)
    monkeypatch.setattr(update, "prepare_environment", lambda: None)
    monkeypatch.setenv("SUDO_USER", "operator")
    real_lstat = Path.lstat
    def root_owned_lstat(path):
        info = real_lstat(path)
        if path.parent == base:
            fields = list(info)
            fields[4] = 0
            return os.stat_result(fields)
        return info
    monkeypatch.setattr(Path, "lstat", root_owned_lstat)
    new_hashes = {name: digest(value) for name, value in new.items()}
    payload = {
        "files": {name: base64.b64encode(value).decode() for name, value in new.items()},
        "old": {name: digest(value) for name, value in old.items()},
        "new": new_hashes,
    }
    return SimpleNamespace(base=base, data=data, old=old, new=new, new_hashes=new_hashes,
                           payload=payload, baseline=baseline)


def test_update_replaces_helpers_recipes_and_baseline(environment, monkeypatch, capsys):
    responses = [status(), status(environment.new_hashes)]
    monkeypatch.setattr(update, "read_status", lambda user: responses.pop(0))
    update.update(environment.payload)
    for name, value in environment.new.items():
        assert (environment.base / name).read_bytes() == value
    baseline = json.loads((environment.base / "baseline.json").read_bytes())
    assert baseline["files"] == environment.new_hashes
    backups = list(environment.data.glob("admin-update-*"))
    assert len(backups) == 1
    assert (backups[0] / "operations.py").read_bytes() == environment.old["operations.py"]
    audit = (environment.data / "audit.jsonl").read_text()
    assert '"result":"ok"' in audit and '"result":"started"' in audit
    assert "NAS_OPS_UPDATED" in capsys.readouterr().out


def test_update_refuses_unexpected_old_files_before_writing(environment, monkeypatch):
    state = environment.payload["old"]
    state["operations.py"] = "0" * 64
    monkeypatch.setattr(update, "read_status", lambda user: status())
    with pytest.raises(RuntimeError, match="unexpected installed file"):
        update.update(environment.payload)
    for name, value in environment.old.items():
        assert (environment.base / name).read_bytes() == value
    assert not list(environment.data.glob("admin-update-*"))


def test_approved_update_refuses_changed_generation_before_backup(environment, monkeypatch):
    observed = status()
    observed.update(generation=23, pending=None, platform="platform")
    environment.payload["binding"] = {
        "installation": observed["installation"], "platform": "platform", "generation": 22, "pending": None,
        "containers": {name: row["current"]["id"] for name, row in observed["services"].items()},
    }
    monkeypatch.setattr(update, "read_status", lambda user: observed)
    with pytest.raises(RuntimeError, match="status changed since approval"):
        update.update(environment.payload)
    assert not list(environment.data.glob("admin-update-*"))


def test_update_accepts_deployed_state_but_refuses_unmanaged_service(environment, monkeypatch):
    current = status()
    monkeypatch.setattr(update, "read_status", lambda user: current)
    update.verify_status(current, environment.baseline)
    current = status()
    current["services"]["ck-mcp"]["managed"] = False
    with pytest.raises(RuntimeError, match="managed service changed"):
        update.verify_status(current, environment.baseline)


def test_update_restores_old_state_when_verification_fails(environment, monkeypatch, capsys):
    responses = [status(), RuntimeError("post-update check failed"), status()]
    def fake_read(user):
        value = responses.pop(0)
        if isinstance(value, Exception):
            raise value
        return value
    monkeypatch.setattr(update, "read_status", fake_read)
    with pytest.raises(RuntimeError, match="post-update check failed"):
        update.update(environment.payload)
    for name, value in environment.old.items():
        assert (environment.base / name).read_bytes() == value
    baseline = json.loads((environment.base / "baseline.json").read_bytes())
    assert baseline["files"] == environment.baseline["files"]
    audit = (environment.data / "audit.jsonl").read_text()
    assert '"result":"rolled-back"' in audit
    assert "NAS_OPS_UPDATE_ROLLED_BACK" in capsys.readouterr().out
