"""M6.5-C: the CK MCP write client stays independent of the read client."""
import json
import re
import sys

import pytest

from nas_engine import (CLIENT, NAMES, REVOKED, TOKEN, cli, control, engine, ops, packet,  # noqa: F401
                        resources, system)

PORTFOLIO = NAMES["openportfolio"]
MIGRATION = {"units": [{"service": "openportfolio", "source": "current",
                        "profile": {"api_clients_directory": True}, "rollback": "automatic"}]}
UPDATE = {"units": [{"service": "openportfolio", "source": {"image": "sha256:" + "2" * 64},
                     "profile": None, "rollback": "schema"}]}
WRITE_TOKEN = "opk_" + "w" * 43
WRITE = {"id": "ck-mcp-write", "keyId": "ck-mcp-write-20261222-bbbbbb",
         "tokenSha256": ops.digest(WRITE_TOKEN.encode()),
         "scopes": ["operations:prepare", "imports:preview", "parqet:sync"],
         "notBefore": "2026-12-22T00:00:00Z", "expiresAt": "2099-01-01T00:00:00Z"}
READ_TOKEN = "/run/secrets/openportfolio_read_token"
WRITE_TARGET = "/run/secrets/openportfolio_write_token"
OP_HOST = "portfolio.example.test"
WRITE_PROFILE = {
    "environment": {
        "OPENPORTFOLIO_URL": "https://" + OP_HOST,
        "OPENPORTFOLIO_OPERATORS": "a" * 64,
        "OPENPORTFOLIO_READ_TOKEN_FILE": READ_TOKEN,
        "OPENPORTFOLIO_WRITE_TOKEN_FILE": WRITE_TARGET,
    },
    "extra_hosts": [OP_HOST + ":host-gateway"],
}


def migrate(engine):
    result = control.run("release", packet("release", "*", MIGRATION))
    assert result["status"] == "completed", result
    return engine.registry.with_suffix("")


def directory(engine):
    return engine.registry.with_suffix("")


def registry(engine):
    return resources._read_registry(str(directory(engine)))


def read_file(engine):
    return engine.token


def write_file(engine):
    return engine.token.parent / "openportfolio_write_token"


def write_entry(engine, client="ck-mcp-write"):
    return next(row for row in registry(engine)["clients"] if row["id"] == client)


def identity(engine):
    return {name: (item["Id"], item["State"].get("StartedAt")) for name, item in engine.items.items()}


def key(action, client="ck-mcp-write", days=90):
    return control.run("api-client-" + action, packet(
        "api-client-" + action, "openportfolio", {"client": client, "days": days}))["result"]


def revoke(client="ck-mcp-write"):
    status = control.read_status()[0]
    expires = status["time"] + 600
    payload = {"client": client}
    return control.run("api-client-revoke", ops.encode(dict(
        service="openportfolio", payload=payload, expires=expires,
        approval=control.revocation(status["installation"], payload, expires))))["result"]


def works(engine, token, path="/api/v1/operations"):
    engine.sleep(6)
    return engine.portfolio_request(None, path, token) == 200


def denied(engine, token, path="/api/v1/operations"):
    engine.sleep(6)
    return engine.portfolio_request(None, path, token)


def seed_both(engine, extra=0):
    """Put the read and write clients plus other entries into the file before migrating."""
    data = json.loads(engine.registry.read_bytes())
    data["clients"].append(dict(WRITE))
    data["clients"] += [dict(CLIENT, id="fixture-%d" % i, keyId="fixture-%d" % i,
                             tokenSha256=ops.digest(b"%d" % i)) for i in range(extra)]
    engine.registry.write_bytes(ops.encode(data))
    write_file(engine).write_text(WRITE_TOKEN + "\n")
    write_file(engine).chmod(0o600)


# ---------------------------------------------------------------- definition and creation

def test_write_client_is_separate_and_never_books():
    assert resources.API_CLIENTS == {
        "ck-mcp-read": {"kind": "read", "scopes": ["portfolio:read"]},
        "ck-mcp-write": {"kind": "write", "scopes": ["operations:prepare", "imports:preview", "parqet:sync"]},
    }
    assert resources.API_CLIENT_PROBES == {"read": "/api/v1/summary", "write": "/api/v1/operations"}
    assert set(resources.API_CLIENTS["ck-mcp-write"]["scopes"]) == {"operations:prepare", "imports:preview", "parqet:sync"}


def test_create_write_client_keeps_read_key_file_row_and_pins(engine):
    migrate(engine)
    read_before = read_file(engine).read_bytes()
    read_info = read_file(engine).stat()
    read_row = dict(write_entry(engine, "ck-mcp-read"))
    before, pins = identity(engine), engine.state()["mounts"]

    created = key("create")
    assert created["client"] == "ck-mcp-write" and created["revoked"] == []
    assert created["scopes"] == ["operations:prepare", "imports:preview", "parqet:sync"]
    assert re.fullmatch(r"ck-mcp-write-\d{8}-[0-9a-f]{6}", created["key"])
    assert created["expiresAt"].endswith("Z")

    write = write_file(engine)
    write_token = write.read_text().strip()
    assert read_file(engine).read_bytes() == read_before
    assert read_file(engine).stat().st_ino == read_info.st_ino
    assert write.stat().st_ino != read_info.st_ino
    assert re.fullmatch(r"opk_[A-Za-z0-9_-]{43}", write_token)
    assert write.stat().st_mode & 0o777 == 0o600 and write.stat().st_nlink == 1
    # The first-file creation follows the same ownership as the read token.
    assert (write.stat().st_uid, write.stat().st_gid) == (read_info.st_uid, read_info.st_gid)

    assert write_entry(engine, "ck-mcp-read") == read_row
    row = write_entry(engine)
    assert row["scopes"] == ["operations:prepare", "imports:preview", "parqet:sync"]
    assert row["tokenSha256"] == ops.digest(write_token.encode()) and not row.get("revoked")

    # The synthetic upstream enforces the same scope separation as OpenPortfolio.
    assert engine.portfolio_request(None, "/api/v1/summary", write_token) == 403
    assert engine.portfolio_request(None, "/api/v1/operations", TOKEN) == 403
    assert works(engine, write_token, "/api/v1/operations")
    assert works(engine, TOKEN, "/api/v1/summary")

    assert identity(engine) == before and engine.state()["mounts"] == pins
    status = control.run("status", b"")
    ck = status["services"]["ck-mcp"]
    assert ck["openportfolio_write_token"]["present"] is True
    assert ck["openportfolio_write_token"]["configured"] is False
    assert ck["openportfolio_write_token"]["mounted"] is False
    assert ck["openportfolio_read_token"]["present"] is True
    published = ops.encode([created, status, (ops.DATA / "audit.jsonl").read_text()]).decode()
    assert "opk_" not in published and write_token not in published


# ---------------------------------------------------------------- independent lifecycle

def test_write_rotation_and_revocation_leave_read_key_untouched(engine):
    migrate(engine)
    read_before = read_file(engine).read_bytes()
    read_row = dict(write_entry(engine, "ck-mcp-read"))
    created = key("create")
    write = write_file(engine)
    inode = write.stat().st_ino
    first = write.read_text().strip()
    before, pins = identity(engine), engine.state()["mounts"]

    rotated = key("rotate")
    second = write.read_text().strip()
    assert rotated["revoked"] == [created["key"]]
    assert second != first and write.stat().st_ino == inode
    assert works(engine, second, "/api/v1/operations")
    assert denied(engine, first, "/api/v1/operations") == 401
    assert works(engine, TOKEN, "/api/v1/summary")
    assert read_file(engine).read_bytes() == read_before
    assert write_entry(engine, "ck-mcp-read") == read_row

    revoked = revoke("ck-mcp-write")
    assert revoked["revoked"] == [rotated["key"]]
    assert 0 <= revoked["effective_after_seconds"] <= 5
    assert engine.portfolio_request(None, "/api/v1/operations", second) == 401
    assert works(engine, TOKEN, "/api/v1/summary")
    assert read_file(engine).read_bytes() == read_before
    assert write_entry(engine, "ck-mcp-read") == read_row
    assert identity(engine) == before and engine.state()["mounts"] == pins

    # The revoked write key is replaced without recreating or touching the read key.
    replacement = key("create")
    replacement_token = write.read_text().strip()
    assert replacement["client"] == "ck-mcp-write"
    assert works(engine, replacement_token, "/api/v1/operations")
    assert works(engine, TOKEN, "/api/v1/summary")
    assert read_file(engine).read_bytes() == read_before


def test_read_key_lifecycle_leaves_write_key_untouched(engine):
    migrate(engine)
    key("create")
    write = write_file(engine)
    token_before = write.read_text().strip()
    inode, write_row = write.stat().st_ino, dict(write_entry(engine))
    read_rotated = key("rotate", client="ck-mcp-read")
    assert read_rotated["client"] == "ck-mcp-read"
    assert write.read_text().strip() == token_before and write.stat().st_ino == inode
    assert write_entry(engine) == write_row
    assert works(engine, token_before, "/api/v1/operations")
    read_new = read_file(engine).read_text().strip()
    assert works(engine, read_new, "/api/v1/summary")

    read_revoked = revoke("ck-mcp-read")
    assert read_revoked["client"] == "ck-mcp-read"
    assert 0 <= read_revoked["effective_after_seconds"] <= 5
    assert write.read_text().strip() == token_before and write.stat().st_ino == inode
    assert write_entry(engine) == write_row
    assert works(engine, token_before, "/api/v1/operations")
    assert denied(engine, read_new, "/api/v1/summary") == 401


def test_write_revocation_during_a_deployment_leaves_read_key_working(engine, monkeypatch):
    migrate(engine)
    created = key("create")
    write_token = write_file(engine).read_text().strip()
    state = engine.state()
    state["builds"] = {"openportfolio": "sha256:" + "2" * 64}
    control.save(state)
    original, revoked = ops.backup, []

    def disturbed(*args, **kwargs):
        if not revoked:
            revoked.append(revoke("ck-mcp-write"))
        return original(*args, **kwargs)

    monkeypatch.setattr(ops, "backup", disturbed)
    result = control.run("release", packet("release", "*", UPDATE))
    assert result["status"] == "completed", result
    assert revoked[0]["revoked"] == [created["key"]]
    assert revoked[0]["effective_after_seconds"] <= 5
    assert denied(engine, write_token, "/api/v1/operations") == 401
    assert works(engine, TOKEN, "/api/v1/summary")


def test_write_revocation_approval_is_bound_to_write_keys(engine):
    migrate(engine)
    created = key("create")
    status = engine.status()
    expires = status["time"] + 600
    payload = {"client": "ck-mcp-write"}
    keys = resources.client_keys(status["services"]["openportfolio"]["registry"]["clients"], "ck-mcp-write")
    assert keys == [created["key"]]
    approval = control.revocation(status["installation"], payload, expires, keys)
    key("rotate")
    request = ops.encode(dict(service="openportfolio", payload=payload, expires=expires, approval=approval))
    with pytest.raises(ops.Rejected, match="keys changed|new revocation plan"):
        control.run("api-client-revoke", request)
    assert works(engine, TOKEN, "/api/v1/summary")
    fresh = revoke("ck-mcp-write")
    assert len(fresh["revoked"]) == 1 and fresh["effective_after_seconds"] <= 5
    assert works(engine, TOKEN, "/api/v1/summary")


@pytest.mark.parametrize("payload", [
    {"client": "ck-mcp-write", "days": 0}, {"client": "ck-mcp-write", "days": 401},
    {"client": "ck-mcp-write", "days": 90, "scopes": ["imports:preview"]},
    {"client": "ck-mcp-write", "days": 90, "scopes": ["operations:prepare", "imports:preview", "ledger:write"]},
    {"client": "ck-mcp-write"},
])
def test_write_client_rejects_other_scopes_and_lifetimes(engine, payload):
    migrate(engine)
    with pytest.raises(ops.Rejected):
        control.run("api-client-create", packet("api-client-create", "openportfolio", payload))
    assert not write_file(engine).exists()


# ---------------------------------------------------------------- limits and drift

@pytest.mark.parametrize("count, accepted", [(31, True), (32, False)])
def test_write_rotation_at_the_capacity_limit_keeps_the_read_key(engine, count, accepted):
    seed_both(engine, extra=count - 3)
    file = migrate(engine) / "clients.json"
    before, info = file.read_bytes(), file.stat()
    if accepted:
        rotated = key("rotate")
        assert len(registry(engine)["clients"]) == 32
        assert works(engine, write_file(engine).read_text().strip(), "/api/v1/operations")
        assert works(engine, TOKEN, "/api/v1/summary")
        assert rotated["client"] == "ck-mcp-write"
        return
    with pytest.raises(ops.Rejected, match="registry is full"):
        key("rotate")
    assert file.read_bytes() == before and file.stat().st_ino == info.st_ino
    assert write_file(engine).read_text().strip() == WRITE_TOKEN
    assert works(engine, WRITE_TOKEN, "/api/v1/operations")
    assert works(engine, TOKEN, "/api/v1/summary")


def test_write_create_is_refused_at_the_capacity_limit(engine):
    data = json.loads(engine.registry.read_bytes())
    data["clients"] += [dict(CLIENT, id="fixture-%d" % i, keyId="fixture-%d" % i,
                             tokenSha256=ops.digest(b"%d" % i)) for i in range(2, 32)]
    engine.registry.write_bytes(ops.encode(data))
    file = migrate(engine) / "clients.json"
    before = file.read_bytes()
    with pytest.raises(ops.Rejected, match="registry is full"):
        key("create")
    assert file.read_bytes() == before and not write_file(engine).exists()
    assert works(engine, TOKEN, "/api/v1/summary")


def test_foreign_registry_drift_is_detected_and_blocks_until_accepted(engine):
    migrate(engine)
    created = key("create")
    write_token = write_file(engine).read_text().strip()
    data = resources._read_registry(str(directory(engine)))
    data["clients"].append(dict(CLIENT, id="intruder", keyId="intruder-1", tokenSha256="1" * 64))
    resources._write_registry(str(directory(engine)), data)
    assert engine.status()["services"]["openportfolio"]["registry"]["match"] is False
    with pytest.raises(ops.Rejected, match="service drift|changed outside"):
        key("rotate")
    assert write_file(engine).read_text().strip() == write_token

    revoked = revoke("ck-mcp-write")
    assert revoked["revoked"] == [created["key"]] and revoked["effective_after_seconds"] <= 5
    assert works(engine, TOKEN, "/api/v1/summary")

    control.run("accept", packet("accept", "openportfolio"))
    status = engine.status()["services"]["openportfolio"]["registry"]
    assert status["match"] is True
    assert {row["id"] for row in status["clients"]} >= {"ck-mcp-read", "ck-mcp-write", "intruder"}


# ---------------------------------------------------------------- profile and CLI

def test_write_profile_mounts_the_created_write_token_without_changing_read(engine):
    migrate(engine)
    key("create")
    read_before = read_file(engine).read_bytes()
    write_before = write_file(engine).read_bytes()
    control.run("configure", packet("configure", "ck-mcp", WRITE_PROFILE))
    item = engine.items[NAMES["ck-mcp"]]
    env = resources.environment(item)
    assert env["OPENPORTFOLIO_READ_TOKEN_FILE"] == READ_TOKEN
    assert env["OPENPORTFOLIO_WRITE_TOKEN_FILE"] == WRITE_TARGET
    dests = {mount["Destination"]: mount for mount in item["Mounts"]}
    assert dests[READ_TOKEN]["RW"] is False and dests[WRITE_TARGET]["RW"] is False
    assert dests[READ_TOKEN]["Source"] == str(read_file(engine))
    assert dests[WRITE_TARGET]["Source"] == str(write_file(engine))
    assert read_file(engine).read_bytes() == read_before
    assert write_file(engine).read_bytes() == write_before
    status = control.run("status", b"")
    ck = status["services"]["ck-mcp"]
    assert ck["managed"] and ck["mounts_match"]
    for kind in ("read", "write"):
        assert ck["openportfolio_" + kind + "_token"]["configured"] is True
        assert ck["openportfolio_" + kind + "_token"]["mounted"] is True
    published = ops.encode([status, (ops.DATA / "audit.jsonl").read_text()]).decode()
    assert read_before.decode().strip() not in published
    assert write_before.decode().strip() not in published


def test_cli_plans_and_applies_write_client_create(engine, monkeypatch):
    migrate(engine)
    calls = []

    def invoke(settings, action, raw=b""):
        calls.append(action)
        return control.run(action, raw)

    monkeypatch.setattr(cli, "config", lambda: {})
    monkeypatch.setattr(cli, "invoke", invoke)
    monkeypatch.setattr(cli, "artifact_warnings", lambda settings, status: [])
    command = ["api-client-create", "openportfolio", "--target", "ck-mcp-write", "--days", "30"]
    monkeypatch.setattr(sys, "argv", ["cli", "plan", *command])
    plan = cli.main()
    assert plan["service"] == "openportfolio" and plan["action"] == "api-client-create"
    assert plan["target"] == {"client": "ck-mcp-write", "days": 30}
    assert not write_file(engine).exists()
    calls.clear()
    monkeypatch.setattr(sys, "argv", ["cli", "apply", *command, "--approved", plan["plan"]])
    result = cli.main()
    assert result["result"]["client"] == "ck-mcp-write"
    assert "api-client-create" in calls and write_file(engine).exists()


@pytest.mark.parametrize("action", ["api-client-create", "api-client-rotate"])
def test_cli_refuses_write_client_actions_until_helpers_are_updated(action, monkeypatch):
    """The installed v0.7.0 helpers cannot manage the new target; update first."""
    monkeypatch.setattr(cli, "config", lambda: {})
    monkeypatch.setattr(cli, "invoke", lambda settings, name: {
        "services": {"ck-mcp": {}, "openportfolio": {}}, "artifacts": {}})
    monkeypatch.setattr(cli, "artifact_warnings", lambda settings, status: ["outdated helpers"])
    monkeypatch.setattr(sys, "argv", ["cli", "apply", action, "openportfolio",
                                      "--target", "ck-mcp-write", "--approved", "x"])
    with pytest.raises(ops.Rejected, match="outdated"):
        cli.main()
