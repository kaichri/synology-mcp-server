"""M6.3c NAS-Admin integration tests: S-11, S-13, S-15, OpenPortfolio config and extra_hosts."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace

import pytest

from test_nas_deployment import cli, container, control, ops, packet, system  # noqa: F401
from test_nas_precheck import CK, ck, engine  # noqa: F401

resources = cli.resources

OP_HOST = "portfolio.example.test"
OP_URL = f"https://{OP_HOST}"
OP_OPERATOR = "a" * 64
OP_OPERATOR_2 = "b" * 64
OP_READ_CANARY = "opk_ReadTokenCanaryMustNeverLeak0123456789abcde"
OP_WRITE_CANARY = "opk_WriteTokenCanaryMustNeverLeak0123456789abcd"
OP_READ_TARGET = "/run/secrets/openportfolio_read_token"
OP_WRITE_TARGET = "/run/secrets/openportfolio_write_token"


def _read_only_profile(**extra_env):
    env = {
        "OPENPORTFOLIO_URL": OP_URL,
        "OPENPORTFOLIO_OPERATORS": OP_OPERATOR,
        "OPENPORTFOLIO_READ_TOKEN_FILE": OP_READ_TARGET,
    }
    env.update(extra_env)
    return {"environment": env, "extra_hosts": [f"{OP_HOST}:host-gateway"]}


def _write_profile(**extra_env):
    p = _read_only_profile(OPENPORTFOLIO_WRITE_TOKEN_FILE=OP_WRITE_TARGET, **extra_env)
    return p


@pytest.fixture
def ck_op(ck, monkeypatch):
    """Extend the ck-mcp fixture with synthetic read/write OpenPortfolio token files (10001:10001, 0600)."""
    read_file = ck.execute.parent / "openportfolio_read_token"
    write_file = ck.execute.parent / "openportfolio_write_token"
    read_file.write_text(OP_READ_CANARY + "\n")
    write_file.write_text(OP_WRITE_CANARY + "\n")
    ck.meta[str(read_file)] = dict(ino=101, mode=0o100600, uid=10001, gid=10001, nlink=1)
    ck.meta[str(write_file)] = dict(ino=102, mode=0o100600, uid=10001, gid=10001, nlink=1)
    ck.op_read = read_file
    ck.op_write = write_file
    return ck


def _engine_with_extra_hosts(ck_obj, monkeypatch, calls):
    """Extend test_nas_precheck.engine so simulated Docker create also preserves HostConfig.ExtraHosts."""
    engine(ck_obj, monkeypatch, calls)
    orig_create = ops.engine_create

    def engine_create_eh(name, body):
        cid = orig_create(name, body)
        ck_obj.items[name]["HostConfig"]["ExtraHosts"] = copy.deepcopy(
            body["HostConfig"].get("ExtraHosts")
        )
        return cid

    monkeypatch.setattr(ops, "engine_create", engine_create_eh)


# ------------------------------------------------------------------ Section 4: OpenPortfolio config validation

@pytest.mark.parametrize("payload", [
    _read_only_profile(),
    _read_only_profile(OPENPORTFOLIO_TIMEOUT_SECONDS="15"),
    _read_only_profile(OPENPORTFOLIO_TIMEOUT_SECONDS=60),
    _read_only_profile(OPENPORTFOLIO_TIMEOUT_SECONDS="1"),
    _read_only_profile(OPENPORTFOLIO_OPERATORS=f"{OP_OPERATOR},{OP_OPERATOR_2}"),
    {"environment": _read_only_profile()["environment"]},  # without extra_hosts is also valid
    _write_profile(),
    {"environment": {
        "OPENPORTFOLIO_URL": f"https://{OP_HOST}:8443",
        "OPENPORTFOLIO_OPERATORS": OP_OPERATOR,
        "OPENPORTFOLIO_READ_TOKEN_FILE": OP_READ_TARGET,
    }, "extra_hosts": [f"{OP_HOST}:host-gateway"]},
])
def test_valid_openportfolio_ck_overlay_accepted(payload):
    resources.validate_overlay("ck-mcp", payload)


@pytest.mark.parametrize("payload", [
    # Missing required companion fields (fail-closed)
    {"environment": {"OPENPORTFOLIO_URL": OP_URL}},
    {"environment": {"OPENPORTFOLIO_URL": OP_URL, "OPENPORTFOLIO_OPERATORS": OP_OPERATOR}},
    {"environment": {"OPENPORTFOLIO_URL": OP_URL, "OPENPORTFOLIO_READ_TOKEN_FILE": OP_READ_TARGET}},
    {"environment": {"OPENPORTFOLIO_READ_TOKEN_FILE": OP_READ_TARGET}},
    {"environment": {"OPENPORTFOLIO_WRITE_TOKEN_FILE": OP_WRITE_TARGET}},
    {"environment": {"OPENPORTFOLIO_TIMEOUT_SECONDS": "15"}},
    # Disallowed CA file and unknown variables
    _read_only_profile(OPENPORTFOLIO_CA_FILE="/run/secrets/ca.pem"),
    _read_only_profile(OPENPORTFOLIO_CA_FILE=""),
    _read_only_profile(OPENPORTFOLIO_UNKNOWN="1"),
    _read_only_profile(OPENPORTFOLIO_READ_TOKEN="opk_inline_forbidden"),
    # Invalid URL / TLS
    _read_only_profile(OPENPORTFOLIO_URL=f"http://{OP_HOST}"),
    _read_only_profile(OPENPORTFOLIO_URL=f"https://{OP_HOST}/api/v1"),
    _read_only_profile(OPENPORTFOLIO_URL=f"https://{OP_HOST}?x=1"),
    _read_only_profile(OPENPORTFOLIO_URL=f"https://{OP_HOST}?"),
    _read_only_profile(OPENPORTFOLIO_URL=f"https://{OP_HOST}#frag"),
    _read_only_profile(OPENPORTFOLIO_URL=f"https://user:pass@{OP_HOST}"),
    _read_only_profile(OPENPORTFOLIO_URL=f"https://{OP_HOST}:0"),
    _read_only_profile(OPENPORTFOLIO_URL=f"https://{OP_HOST}:70000"),
    _read_only_profile(OPENPORTFOLIO_URL="https://"),
    _read_only_profile(OPENPORTFOLIO_URL=""),
    _read_only_profile(OPENPORTFOLIO_URL=f"https://{OP_HOST}\n"),
    # Invalid operator allowlist
    _read_only_profile(OPENPORTFOLIO_OPERATORS=""),
    _read_only_profile(OPENPORTFOLIO_OPERATORS="   "),
    _read_only_profile(OPENPORTFOLIO_OPERATORS="not-a-hash"),
    _read_only_profile(OPENPORTFOLIO_OPERATORS="A" * 64),
    _read_only_profile(OPENPORTFOLIO_OPERATORS=f"{OP_OPERATOR},{OP_OPERATOR}"),
    _read_only_profile(OPENPORTFOLIO_OPERATORS=f"{OP_OPERATOR},"),
    # Invalid timeout
    _read_only_profile(OPENPORTFOLIO_TIMEOUT_SECONDS="0"),
    _read_only_profile(OPENPORTFOLIO_TIMEOUT_SECONDS="61"),
    _read_only_profile(OPENPORTFOLIO_TIMEOUT_SECONDS="-5"),
    _read_only_profile(OPENPORTFOLIO_TIMEOUT_SECONDS="abc"),
    _read_only_profile(OPENPORTFOLIO_TIMEOUT_SECONDS=True),
    # Invalid token target paths
    _read_only_profile(OPENPORTFOLIO_READ_TOKEN_FILE="/run/secrets/other"),
    _read_only_profile(OPENPORTFOLIO_READ_TOKEN_FILE="/etc/passwd"),
    _read_only_profile(OPENPORTFOLIO_WRITE_TOKEN_FILE=OP_READ_TARGET),
    _read_only_profile(OPENPORTFOLIO_WRITE_TOKEN_FILE="/run/secrets/other"),
    # Disallowed extra_hosts
    {"extra_hosts": [f"{OP_HOST}:host-gateway"]},
    {"environment": _read_only_profile()["environment"], "extra_hosts": []},
    {"environment": _read_only_profile()["environment"], "extra_hosts": ["other.example.test:host-gateway"]},
    {"environment": _read_only_profile()["environment"], "extra_hosts": [f"{OP_HOST}:127.0.0.1"]},
    {"environment": _read_only_profile()["environment"], "extra_hosts": [f"{OP_HOST}:host-gateway", "a.test:host-gateway"]},
    {"environment": _read_only_profile()["environment"], "extra_hosts": f"{OP_HOST}:host-gateway"},
    {"environment": {
        "OPENPORTFOLIO_URL": "https://127.0.0.1:8443",
        "OPENPORTFOLIO_OPERATORS": OP_OPERATOR,
        "OPENPORTFOLIO_READ_TOKEN_FILE": OP_READ_TARGET,
    }, "extra_hosts": ["127.0.0.1:host-gateway"]},
])
def test_invalid_openportfolio_ck_overlay_rejected(payload):
    with pytest.raises(ops.Rejected):
        resources.validate_overlay("ck-mcp", payload)


def test_openportfolio_ck_settings_rejected_on_other_services():
    with pytest.raises(ops.Rejected):
        resources.validate_overlay("worker-mcp", _read_only_profile())
    with pytest.raises(ops.Rejected):
        resources.validate_overlay("openportfolio", {"extra_hosts": [f"{OP_HOST}:host-gateway"]})


# ------------------------------------------------------------------ Section 5 (S-13) & Section 6: mounts, extra_hosts, rollback

def test_s13_staged_readonly_then_write_and_rollback_preserves_foreign_extra_hosts(ck_op, monkeypatch):
    calls = []
    _engine_with_extra_hosts(ck_op, monkeypatch, calls)
    ck_op.items[CK]["HostConfig"]["ExtraHosts"] = ["existing.internal:10.0.0.5"]

    # Stufe B: Read-only activation (no write token mount)
    control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    item = ck_op.items[CK]
    env = resources.environment(item)
    assert env["OPENPORTFOLIO_URL"] == OP_URL
    assert env["OPENPORTFOLIO_READ_TOKEN_FILE"] == OP_READ_TARGET
    assert "OPENPORTFOLIO_WRITE_TOKEN_FILE" not in env
    dests = {m["Destination"]: m for m in item["Mounts"]}
    assert OP_READ_TARGET in dests and dests[OP_READ_TARGET]["RW"] is False
    assert OP_WRITE_TARGET not in dests
    assert item["HostConfig"]["ExtraHosts"] == ["existing.internal:10.0.0.5", f"{OP_HOST}:host-gateway"]

    st_b = control.run("status", b"")
    ck_st = st_b["services"]["ck-mcp"]
    assert ck_st["managed"] and ck_st["mounts_match"]
    assert ck_st["openportfolio_read_token"]["mounted"] is True
    assert ck_st["openportfolio_write_token"]["mounted"] is False
    assert OP_READ_CANARY not in ops.encode(st_b).decode()
    assert OP_WRITE_CANARY not in ops.encode(st_b).decode()

    # Stufe C: Add write key in a second approved configure
    control.run("configure", packet("configure", "ck-mcp", _write_profile()))
    item_c = ck_op.items[CK]
    dests_c = {m["Destination"]: m for m in item_c["Mounts"]}
    assert OP_READ_TARGET in dests_c and OP_WRITE_TARGET in dests_c
    assert dests_c[OP_WRITE_TARGET]["RW"] is False
    # No duplicate extra_hosts entry on reconfigure
    assert item_c["HostConfig"]["ExtraHosts"] == ["existing.internal:10.0.0.5", f"{OP_HOST}:host-gateway"]

    # Rollback returns cleanly to Stufe B (without write mount)
    control.run("rollback", packet("rollback", "ck-mcp"))
    item_rb = ck_op.items[CK]
    assert OP_WRITE_TARGET not in {m["Destination"] for m in item_rb["Mounts"]}
    assert OP_READ_TARGET in {m["Destination"] for m in item_rb["Mounts"]}
    assert control.run("status", b"")["services"]["ck-mcp"]["mounts_match"] is True


@pytest.mark.parametrize("problem", [
    "missing", "owner-root", "gid-root", "mode-0640", "mode-0644", "mode-0400",
    "symlink", "hardlink", "same-as-execute", "too-small", "too-large",
])
def test_s13_unsafe_read_token_file_rejected_before_any_change(ck_op, monkeypatch, problem):
    calls = []
    _engine_with_extra_hosts(ck_op, monkeypatch, calls)
    entry = ck_op.meta[str(ck_op.op_read)]
    if problem == "missing":
        ck_op.op_read.unlink()
    elif problem == "owner-root":
        entry["uid"] = 0
    elif problem == "gid-root":
        entry["gid"] = 0
    elif problem == "mode-0640":
        entry["mode"] = 0o100640
    elif problem == "mode-0644":
        entry["mode"] = 0o100644
    elif problem == "mode-0400":
        entry["mode"] = 0o100400
    elif problem == "symlink":
        entry["mode"] = stat.S_IFLNK | 0o600
    elif problem == "hardlink":
        entry["nlink"] = 2
    elif problem == "same-as-execute":
        entry["ino"] = 1
    elif problem == "too-small":
        entry["size"] = 8
    elif problem == "too-large":
        entry["size"] = 4096

    with pytest.raises(ops.Rejected, match="openportfolio"):
        control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    assert ("backup",) not in calls and not control.read_status()[0]["pending"]


def test_s13_identical_read_and_write_token_inodes_rejected(ck_op, monkeypatch):
    calls = []
    _engine_with_extra_hosts(ck_op, monkeypatch, calls)
    ck_op.meta[str(ck_op.op_write)]["ino"] = ck_op.meta[str(ck_op.op_read)]["ino"]
    with pytest.raises(ops.Rejected, match="openportfolio"):
        control.run("configure", packet("configure", "ck-mcp", _write_profile()))
    assert ("backup",) not in calls


def test_s13_token_file_swapped_after_approval_rejected(ck_op, monkeypatch):
    calls = []
    _engine_with_extra_hosts(ck_op, monkeypatch, calls)
    raw = packet("configure", "ck-mcp", _read_only_profile())
    ck_op.meta[str(ck_op.op_read)]["ino"] = 999
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("configure", raw)
    assert ("backup",) not in calls


def test_s13_diagnose_exposes_metadata_without_secret_values(ck_op, monkeypatch):
    calls = []
    _engine_with_extra_hosts(ck_op, monkeypatch, calls)
    control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))
    monkeypatch.setattr(ops, "docker", lambda *a, **k: "2.20")
    monkeypatch.setattr(resources, "ck_probe", lambda: [401, 200, 200])
    monkeypatch.setattr(resources.subprocess, "run",
                        lambda *a, **k: SimpleNamespace(returncode=0, stdout=b"ok"))
    item = copy.deepcopy(ck_op.items[CK])
    item["HostConfig"].update(Memory=0, CpuShares=0)
    details = resources.diagnose("ck-mcp", item)
    assert details["openportfolio_read_token"]["present"] is True
    assert "identity" not in details["openportfolio_read_token"]
    assert details["extra_hosts"] == [f"{OP_HOST}:host-gateway"]
    assert OP_READ_CANARY not in json.dumps(details)
    assert OP_WRITE_CANARY not in json.dumps(details)


# ------------------------------------------------------------------ Section 7 (S-15) & Section 8 (S-11): OpenPortfolio recipe

def _openportfolio_container(tmp_path, *, include_backups=True, include_secrets=True,
                             trusted_proxies="172.18.0.1/32", memory=256 * 1024 * 1024,
                             port_ip="127.0.0.1", user="10001:10001", readonly=True,
                             cap_drop=("ALL",), extra_mounts=()):
    item = container("a" * 64)
    item["Name"] = "/openportfolio-openportfolio-1"
    item["Config"]["User"] = user
    item["Config"]["Labels"] = {
        "com.docker.compose.project": "openportfolio",
        "com.docker.compose.service": "openportfolio",
    }
    env = ["OPENPORTFOLIO_ENV=production"]
    if trusted_proxies is not None:
        env.append(f"OPENPORTFOLIO_TRUSTED_PROXIES={trusted_proxies}")
    item["Config"]["Env"] = env
    item["HostConfig"].update(
        CapDrop=list(cap_drop),
        ReadonlyRootfs=readonly,
        Memory=memory,
        PortBindings={"8080/tcp": [{"HostIp": port_ip, "HostPort": "18080"}]} if port_ip is not None else {},
    )
    data = tmp_path / "portfolio-data"
    data.mkdir(exist_ok=True)
    mounts = [{"Type": "volume", "Destination": "/data", "Source": str(data), "RW": True}]
    if include_backups:
        mounts.append({"Type": "volume", "Destination": "/backups", "Source": "/vol/backups", "RW": True})
    if include_secrets:
        hfile = tmp_path / "openportfolio_owner_password_hash"
        hfile.write_text("$argon2id$synthetic")
        mounts.append({"Type": "bind", "Destination": "/run/secrets/openportfolio_owner_password_hash",
                       "Source": str(hfile), "RW": False})
    mounts.extend(extra_mounts)
    item["Mounts"] = mounts
    return item


def test_s15_openportfolio_recipe_binding_and_installed_baseline():
    assert cli.RECIPES["openportfolio"] == "430f80fcb4d9674b0e0edf84b7f3ed6657d197f1e6e9cdc39d48ef4cdad5e0ea"
    assert cli.RECIPE_REVISIONS["openportfolio"] == "bbb002f40e9780df597301b320f4f781dc0469d3"
    assert cli.INSTALLED_ARTIFACTS["openportfolio.Dockerfile"] == cli.RECIPES["openportfolio"]


def test_s15_openportfolio_recipe_accepts_production_profile_with_backups_and_secrets(tmp_path):
    api_clients = tmp_path / "openportfolio_api_clients"
    api_clients.write_text('{"version":1,"clients":[]}')
    item = _openportfolio_container(
        tmp_path,
        include_backups=True,
        include_secrets=True,
        extra_mounts=[
            {"Type": "bind", "Destination": "/run/secrets/openportfolio_api_clients",
             "Source": str(api_clients), "RW": False},
            {"Type": "tmpfs", "Destination": "/tmp", "Source": "", "RW": True},
        ],
    )
    spec = ops.recipe("openportfolio", item)
    assert spec["HostConfig"]["ReadonlyRootfs"] is True


@pytest.mark.parametrize("bad_mount", [
    {"Type": "volume", "Destination": "/other", "Source": "/vol/other", "RW": True},
    {"Type": "bind", "Destination": "/etc/passwd", "Source": "__FILE__", "RW": False},
    {"Type": "bind", "Destination": "/run/secrets/openportfolio_owner_password_hash", "Source": "__FILE__", "RW": True},
    {"Type": "bind", "Destination": "/backups", "Source": "__FILE__", "RW": True},
])
def test_s15_openportfolio_recipe_rejects_disallowed_mounts(tmp_path, bad_mount):
    m = dict(bad_mount)
    if m["Source"] == "__FILE__":
        f = tmp_path / "extra_file"
        f.write_text("x")
        m["Source"] = str(f)
    item = _openportfolio_container(tmp_path, include_backups=False, include_secrets=False, extra_mounts=[m])
    with pytest.raises(ops.Rejected):
        ops.recipe("openportfolio", item)


@pytest.mark.parametrize("kwargs", [
    {"user": "1000:1000"},
    {"readonly": False},
    {"cap_drop": ()},
    {"memory": 512 * 1024 * 1024},
    {"memory": 0},
    {"port_ip": "0.0.0.0"},
    {"port_ip": ""},
])
def test_s15_openportfolio_recipe_enforces_hardening_and_256m_limit(tmp_path, kwargs):
    item = _openportfolio_container(tmp_path, **kwargs)
    with pytest.raises(ops.Rejected):
        ops.recipe("openportfolio", item)


@pytest.mark.parametrize("trusted", [
    "172.18.0.1",
    "172.18.0.1/32",
    "127.0.0.1/32",
    "172.18.0.1/32,127.0.0.1/32",
    "::1/128",
])
def test_s11_valid_trusted_proxies_accepted(tmp_path, trusted):
    resources.validate_overlay("openportfolio", {"environment": {"OPENPORTFOLIO_TRUSTED_PROXIES": trusted}})
    item = _openportfolio_container(tmp_path, trusted_proxies=trusted)
    ops.recipe("openportfolio", item)


@pytest.mark.parametrize("bad_trusted", [
    None,
    "",
    "   ",
    "*",
    "all",
    "0.0.0.0/0",
    "::/0",
    "0.0.0.0",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "172.18.0.0/24",
    "fe80::/64",
    "172.18.0.1/32,172.18.0.1/32",
    "not-an-ip",
    "172.18.0.1,172.18.0.2,172.18.0.3",
])
def test_s11_missing_or_broad_trusted_proxies_rejected(tmp_path, bad_trusted):
    item = _openportfolio_container(tmp_path, trusted_proxies=bad_trusted)
    with pytest.raises(ops.Rejected):
        ops.recipe("openportfolio", item)
    if bad_trusted is not None:
        with pytest.raises(ops.Rejected):
            resources.validate_overlay("openportfolio", {"environment": {"OPENPORTFOLIO_TRUSTED_PROXIES": bad_trusted}})


def test_s13_token_file_swapped_during_cutover_detected(ck_op, monkeypatch):
    calls = []
    _engine_with_extra_hosts(ck_op, monkeypatch, calls)
    original = ops.switch

    def switch_and_swap(*args, **kwargs):
        ck_op.meta[str(ck_op.op_read)]["ino"] = 777
        return original(*args, **kwargs)

    monkeypatch.setattr(ops, "switch", switch_and_swap)
    with pytest.raises(ops.Rejected, match="openportfolio read token file changed"):
        control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))


def test_extra_hosts_drift_in_created_candidate_rejected_by_switch(ck_op, monkeypatch):
    calls = []
    _engine_with_extra_hosts(ck_op, monkeypatch, calls)
    orig_create = ops.engine_create

    def drifting_create(name, body):
        cid = orig_create(name, body)
        ck_op.items[name]["HostConfig"]["ExtraHosts"] = ["evil.example:1.2.3.4"]
        return cid

    monkeypatch.setattr(ops, "engine_create", drifting_create)
    with pytest.raises(ops.Rejected, match="candidate mismatch"):
        control.run("configure", packet("configure", "ck-mcp", _read_only_profile()))


def test_s15_openportfolio_candidate_passes_oci_build_args(monkeypatch):
    build_calls = []

    def fake_docker(*args, **kwargs):
        build_calls.append(args)
        if args[0] == "image":
            return json.dumps([{"Id": "sha256:" + "9" * 64, "Config": {"Volumes": None}}])
        return ""

    monkeypatch.setattr(ops, "docker", fake_docker)
    rev = "bbb002f40e9780df597301b320f4f781dc0469d3"
    img = ops.candidate("openportfolio", {"revision": rev, "files": {}}, b"tar")
    assert img == "sha256:" + "9" * 64
    build_cmd = next(c for c in build_calls if c[0] == "build")
    assert "OPENPORTFOLIO_REVISION=" + rev in build_cmd
    assert "OPENPORTFOLIO_VERSION=git-" + rev[:12] in build_cmd


def test_s15_openportfolio_source_context_from_qualified_commit():
    repo = Path(os.environ.get("OPENPORTFOLIO_REPO", Path(__file__).resolve().parents[2] / "open-portfolio"))
    if not (repo / ".git").exists():
        pytest.skip("OpenPortfolio checkout not present; set OPENPORTFOLIO_REPO")
    payload = cli.source({"PORTFOLIO_REPO": str(repo)}, "openportfolio", cli.RECIPE_REVISIONS["openportfolio"])
    assert payload["revision"] == "bbb002f40e9780df597301b320f4f781dc0469d3"
    assert len(ops.encode(payload)) < ops.MAX_REQUEST - 256
    assert {"go.mod", "go.sum", "web/embed.go", "frontend/package.json"} <= set(payload["files"])
