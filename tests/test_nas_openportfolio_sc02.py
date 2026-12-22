"""SC-02: a read-only OpenPortfolio profile removes an inherited write key path."""
import copy
import json

import pytest

from test_nas_deployment import control, ops, packet, system  # noqa: F401 (fixtures)
from test_nas_precheck import ck  # noqa: F401 (fixtures)
from test_nas_openportfolio_m63c import (
    CK,
    OP_HOST,
    OP_OPERATOR,
    OP_READ_TARGET,
    OP_WRITE_CANARY,
    OP_WRITE_TARGET,
    OP_URL,
    _engine_with_extra_hosts,
    _read_only_profile,
    _write_profile,
    ck_op,
)

resources = control.resources


def engine(ck_op_obj, monkeypatch, calls):
    """Model Engine 24 mount replacement: candidates no longer inherit removed binds."""
    _engine_with_extra_hosts(ck_op_obj, monkeypatch, calls)
    base = ops.engine_create

    def create_from_spec(name, body):
        cid = base(name, body)
        item = ck_op_obj.items[name]
        host = body["HostConfig"]
        item["HostConfig"]["Mounts"] = copy.deepcopy(host.get("Mounts"))
        item["HostConfig"]["Binds"] = copy.deepcopy(host.get("Binds"))
        planned = {m.get("Target") for m in host.get("Mounts") or []}
        if OP_WRITE_TARGET not in planned:
            item["Mounts"] = [m for m in item["Mounts"] if m["Destination"] != OP_WRITE_TARGET]
        return cid

    monkeypatch.setattr(ops, "engine_create", create_from_spec)


def op_env(ck_op_obj):
    return {k: v for k, v in resources.environment(ck_op_obj.items[CK]).items()
            if k.startswith("OPENPORTFOLIO_")}


def write_dests(ck_op_obj):
    return {m["Destination"] for m in ck_op_obj.items[CK]["Mounts"]}


def write_status():
    return control.run("status", b"")["services"]["ck-mcp"]["openportfolio_write_token"]


def repo_baseline(ck_op_obj):
    base = control.baseline()
    (ops.BASE / "baseline.json").write_bytes(ops.encode(base))
    state = json.loads((ops.DATA / "state.json").read_bytes())
    state["current"] = base["containers"]
    control.save(state)


def test_sc02_initial_read_only_profile_has_no_write_configuration(ck_op, monkeypatch):
    calls = []
    engine(ck_op, monkeypatch, calls)
    before = ck_op.op_write.read_text()
    control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    assert op_env(ck_op) == {
        "OPENPORTFOLIO_URL": OP_URL,
        "OPENPORTFOLIO_OPERATORS": OP_OPERATOR,
        "OPENPORTFOLIO_READ_TOKEN_FILE": OP_READ_TARGET,
    }
    assert OP_WRITE_TARGET not in write_dests(ck_op)
    assert OP_READ_TARGET in write_dests(ck_op)
    status = write_status()
    assert not status["configured"] and not status["mounted"]
    assert ck_op.op_write.read_text() == before


def test_sc02_proposal_only_to_read_only_removes_write_env_and_mount(ck_op, monkeypatch):
    calls = []
    engine(ck_op, monkeypatch, calls)
    write_before = ck_op.op_write.read_text()
    control.run("configure", packet("configure", "ck-mcp", _write_profile()))
    assert OP_WRITE_TARGET in write_dests(ck_op)
    assert op_env(ck_op)["OPENPORTFOLIO_WRITE_TOKEN_FILE"] == OP_WRITE_TARGET

    control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    assert op_env(ck_op) == {
        "OPENPORTFOLIO_URL": OP_URL,
        "OPENPORTFOLIO_OPERATORS": OP_OPERATOR,
        "OPENPORTFOLIO_READ_TOKEN_FILE": OP_READ_TARGET,
    }
    assert OP_WRITE_TARGET not in write_dests(ck_op)
    assert OP_READ_TARGET in write_dests(ck_op)
    status = write_status()
    assert not status["configured"] and not status["mounted"]
    assert control.run("status", b"")["services"]["ck-mcp"]["mounts_match"]
    # Removing the bind never deletes the source file.
    assert ck_op.op_write.read_text() == write_before


def test_sc02_read_only_to_proposal_only_requires_approval_and_adds_write_mount(ck_op, monkeypatch):
    calls = []
    engine(ck_op, monkeypatch, calls)
    control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    assert OP_WRITE_TARGET not in write_dests(ck_op)

    rejected = json.loads(packet("configure", "ck-mcp", _write_profile()))
    rejected["approval"] = "0" * 64
    with pytest.raises(ops.Rejected, match="approval|stale"):
        control.run("configure", ops.encode(rejected))
    assert OP_WRITE_TARGET not in write_dests(ck_op)
    assert not write_status()["configured"]

    control.run("configure", packet("configure", "ck-mcp", _write_profile()))
    assert OP_WRITE_TARGET in write_dests(ck_op)
    assert op_env(ck_op)["OPENPORTFOLIO_WRITE_TOKEN_FILE"] == OP_WRITE_TARGET
    status = write_status()
    assert status["configured"] and status["mounted"]


def test_sc02_foreign_mounts_and_configuration_survive_read_only_switch(ck_op, monkeypatch):
    foreign = ck_op.execute.parent / "foreign_keep"
    foreign.write_text("foreign-only")
    foreign_mount = {
        "Type": "bind", "Source": str(foreign), "Destination": "/run/foreign_keep", "RW": False}
    ck_op.items[CK]["Mounts"].append(copy.deepcopy(foreign_mount))
    ck_op.items[CK]["HostConfig"]["Mounts"] = [
        {"Type": "bind", "Source": str(foreign), "Target": "/run/foreign_keep", "ReadOnly": True}]
    ck_op.items[CK]["HostConfig"]["Binds"] = [
        str(foreign) + ":/run/foreign_keep:ro"]
    ck_op.items[CK]["Config"]["Env"].append("FOREIGN_SETTING=keep")
    repo_baseline(ck_op)
    calls = []
    engine(ck_op, monkeypatch, calls)

    control.run("configure", packet("configure", "ck-mcp", _write_profile()))
    control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    item = ck_op.items[CK]
    assert resources.environment(item)["FOREIGN_SETTING"] == "keep"
    assert "TOKEN=secret" in item["Config"]["Env"]
    assert "/run/foreign_keep" in {m["Destination"] for m in item["Mounts"]}
    host_mounts = item["HostConfig"]["Mounts"]
    assert {"Type": "bind", "Source": str(foreign), "Target": "/run/foreign_keep",
            "ReadOnly": True} in host_mounts
    assert OP_WRITE_TARGET not in {m.get("Target") for m in host_mounts}
    assert OP_READ_TARGET in {m.get("Target") for m in host_mounts}
    assert item["HostConfig"]["Binds"] == [str(foreign) + ":/run/foreign_keep:ro"]
    assert OP_WRITE_TARGET not in write_dests(ck_op)
    assert not write_status()["mounted"]


def test_sc02_contradictory_inherited_write_setting_is_discarded(ck_op, monkeypatch):
    calls = []
    engine(ck_op, monkeypatch, calls)
    control.run("configure", packet("configure", "ck-mcp", _write_profile()))
    ck_op.items[CK]["Config"]["Env"] = [
        ("OPENPORTFOLIO_WRITE_TOKEN_FILE=/run/secrets/other"
         if e.startswith("OPENPORTFOLIO_WRITE_TOKEN_FILE=") else e)
        for e in ck_op.items[CK]["Config"]["Env"]
    ] + ["OPENPORTFOLIO_FOREIGN=stale"]
    control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    assert OP_WRITE_TARGET not in write_dests(ck_op)
    assert op_env(ck_op) == {
        "OPENPORTFOLIO_URL": OP_URL,
        "OPENPORTFOLIO_OPERATORS": OP_OPERATOR,
        "OPENPORTFOLIO_READ_TOKEN_FILE": OP_READ_TARGET,
    }
    status = write_status()
    assert not status["configured"] and not status["mounted"]


def test_sc02_orphaned_write_mount_without_env_is_removed(ck_op, monkeypatch):
    calls = []
    engine(ck_op, monkeypatch, calls)
    control.run("configure", packet("configure", "ck-mcp", _write_profile()))
    ck_op.items[CK]["Config"]["Env"] = [
        e for e in ck_op.items[CK]["Config"]["Env"]
        if not e.startswith("OPENPORTFOLIO_WRITE_TOKEN_FILE=")]
    assert OP_WRITE_TARGET in write_dests(ck_op)
    control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    assert OP_WRITE_TARGET not in write_dests(ck_op)
    assert "OPENPORTFOLIO_WRITE_TOKEN_FILE" not in op_env(ck_op)


def test_sc02_candidate_reintroducing_write_mount_is_rejected_and_recoverable(ck_op, monkeypatch):
    calls = []
    engine(ck_op, monkeypatch, calls)
    control.run("configure", packet("configure", "ck-mcp", _write_profile()))
    old_id = ck_op.items[CK]["Id"]
    base = ops.engine_create

    def drifting_create(name, body):
        cid = base(name, body)
        if not any(m["Destination"] == OP_WRITE_TARGET
                   for m in ck_op.items[name]["Mounts"]):
            ck_op.items[name]["Mounts"].append({
                "Type": "bind", "Source": str(ck_op.op_write),
                "Destination": OP_WRITE_TARGET, "RW": False})
        return cid

    monkeypatch.setattr(ops, "engine_create", drifting_create)
    with pytest.raises(ops.Rejected, match="candidate mismatch"):
        control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    assert control.read_status()[0]["pending"]["action"] == "configure"
    control.run("rollback", packet("rollback", "ck-mcp"))
    assert ck_op.items[CK]["Id"] == old_id and ck_op.items[CK]["State"]["Running"]
    assert OP_WRITE_TARGET in write_dests(ck_op)
    assert not control.read_status()[0]["pending"]


def test_sc02_failed_backup_keeps_old_profile_and_can_recover(ck_op, monkeypatch):
    calls = []
    engine(ck_op, monkeypatch, calls)
    control.run("configure", packet("configure", "ck-mcp", _write_profile()))
    old_id = ck_op.items[CK]["Id"]
    monkeypatch.setattr(ops, "backup", lambda *a, **k: (_ for _ in ()).throw(TimeoutError()))
    with pytest.raises(TimeoutError):
        control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    assert ck_op.items[CK]["Id"] == old_id and ck_op.items[CK]["State"]["Running"]
    assert OP_WRITE_TARGET in write_dests(ck_op)
    control.run("recover", packet("recover", "ck-mcp"))
    assert ck_op.items[CK]["Id"] == old_id
    assert not control.read_status()[0]["pending"]


def test_sc02_rollback_restores_the_authorized_predecessor(ck_op, monkeypatch):
    calls = []
    engine(ck_op, monkeypatch, calls)
    control.run("configure", packet("configure", "ck-mcp", _write_profile()))
    write_id = ck_op.items[CK]["Id"]
    control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    assert OP_WRITE_TARGET not in write_dests(ck_op)
    control.run("rollback", packet("rollback", "ck-mcp"))
    assert ck_op.items[CK]["Id"] == write_id
    assert OP_WRITE_TARGET in write_dests(ck_op)
    assert control.run("status", b"")["services"]["ck-mcp"]["mounts_match"]
