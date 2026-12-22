"""Registry migration and API key lifecycle without restart, re-pin or root script."""
import io
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from nas_engine import (CLIENT, NAMES, REVOKED, TOKEN, cli, control, engine, ops, packet, query,  # noqa: F401
                        resources, system, unhealthy)

PORTFOLIO = NAMES["openportfolio"]
MIGRATION = {"units": [{"service": "openportfolio", "source": "current", "profile": {"api_clients_directory": True},
                        "rollback": "automatic"}]}
UPDATE = {"units": [{"service": "openportfolio", "source": {"image": "sha256:" + "2" * 64}, "profile": None,
                     "rollback": "schema"}]}


def migrate(engine):
    result = control.run("release", packet("release", "*", MIGRATION))
    assert result["status"] == "completed", result
    return engine.registry.with_suffix("")


def revoke(client="ck-mcp-read"):
    status = control.read_status()[0]
    expires = status["time"] + 600
    payload = {"client": client}
    return control.run("api-client-revoke", ops.encode(dict(
        service="openportfolio", payload=payload, expires=expires,
        approval=control.revocation(status["installation"], payload, expires))))["result"]


def key(action, days=90):
    return control.run("api-client-" + action, packet("api-client-" + action, "openportfolio",
                                                      {"client": "ck-mcp-read", "days": days}))["result"]


def clients(engine):
    return engine.status()["services"]["openportfolio"]["registry"]["clients"]


def works(engine, token):
    engine.sleep(6)
    return engine.portfolio_request(None, "/api/v1/summary", token) == 200


def identity(engine):
    return {name: (item["Id"], item["State"].get("StartedAt")) for name, item in engine.items.items()}


# ---------------------------------------------------------------- migration

def test_migration_keeps_every_client_permission_and_revocation(engine):
    before = clients(engine)
    original = json.loads(engine.registry.read_bytes())
    directory = migrate(engine)
    assert json.loads((directory / "clients.json").read_bytes()) == original
    assert clients(engine) == before and before[0]["scopes"] == CLIENT["scopes"]
    assert before[1]["revoked"] is True and before[1]["scopes"] == REVOKED["scopes"]
    assert works(engine, TOKEN)
    item = engine.items[PORTFOLIO]
    assert resources.registry_mount(item)["Source"] == str(directory) and resources.registry_mount(item)["RW"] is False
    assert resources.environment(item)[resources.API_CLIENTS_ENV].endswith("/openportfolio_api_clients/clients.json")
    info = (directory / "clients.json").stat()
    assert info.st_mode & 0o777 == 0o600 and info.st_nlink == 1 and directory.stat().st_mode & 0o777 == 0o750
    row = engine.status()["services"]["openportfolio"]
    assert row["mounts_match"] and row["registry"]["match"] and row["registry"]["layout"] == "directory"


def test_the_old_file_grants_nothing_after_the_migration(engine):
    inode = engine.registry.stat().st_ino
    migrate(engine)
    assert json.loads(engine.registry.read_bytes())["clients"] == [] and engine.registry.stat().st_ino == inode


@pytest.mark.parametrize("failure", ["create", "health", "view"])
def test_failed_migration_returns_with_all_clients_working(engine, monkeypatch, failure):
    original = engine.registry.read_bytes()
    if failure == "create":
        monkeypatch.setattr(ops, "engine_create", lambda name, body: ops.require(False, "container create failed"))
    elif failure == "health":
        engine.on_start[PORTFOLIO] = unhealthy
    else:
        direct, seen = resources.registry_view, []

        def view(item):
            seen.append(item["Id"])
            # Preflight and the returned container are correct, only the candidate differs.
            return "foreign" if len(seen) == 2 else direct(item)

        monkeypatch.setattr(resources, "registry_view", view)
    result = control.run("release", packet("release", "*", MIGRATION))
    assert result["status"] == "rolled-back"
    assert json.loads(engine.registry.read_bytes()) == json.loads(original)
    assert works(engine, TOKEN) and not (engine.registry.with_suffix("") / "clients.json").exists()
    engine.on_start.clear()
    assert engine.status()["services"]["openportfolio"]["registry"]["match"] is True


def test_repeating_the_migration_is_harmless(engine):
    migrate(engine)
    migrate(engine)
    assert works(engine, TOKEN)


def test_migration_is_bound_to_the_reviewed_clients(engine):
    raw = packet("release", "*", MIGRATION)
    data = json.loads(engine.registry.read_bytes())
    data["clients"][1]["revoked"] = False
    resources._write_registry(str(engine.registry), data)
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("release", raw)


def test_single_configure_cannot_move_the_registry(engine):
    with pytest.raises(ops.Rejected, match="only with a release"):
        control.run("configure", packet("configure", "openportfolio", {"api_clients_directory": True}))


def test_rollback_receives_current_revocations_instead_of_reviving_a_key(engine):
    migrate(engine)
    revoke()
    control.run("rollback", packet("rollback", "openportfolio"))
    assert resources.registry_mount(engine.items[PORTFOLIO])["Source"] == str(engine.registry)
    assert not works(engine, TOKEN)
    assert [row["revoked"] for row in clients(engine)] == [True, True]
    assert engine.status()["services"]["openportfolio"]["registry"]["match"] is True


# ---------------------------------------------------------------- lifecycle

def test_create_rotate_and_revoke_without_restart_or_repin(engine):
    directory = migrate(engine)
    before, pins = identity(engine), engine.state()["mounts"]
    inode = engine.token.stat().st_ino

    rotated = key("rotate")
    second = engine.token.read_text().strip()
    assert second != TOKEN and rotated["revoked"] == [CLIENT["keyId"]]
    assert works(engine, second) and not works(engine, TOKEN)
    assert rotated["scopes"] == ["portfolio:read"]

    assert revoke()["revoked"] == [rotated["key"]]
    assert not works(engine, second)

    created = key("create", 30)
    third = engine.token.read_text().strip()
    assert works(engine, third) and created["revoked"] == []
    # CK MCP reads the token per call through a single-file bind, so its inode must survive.
    assert engine.token.stat().st_ino == inode
    assert identity(engine) == before and engine.state()["mounts"] == pins
    row = engine.status()["services"]
    assert row["openportfolio"]["mounts_match"] and row["ck-mcp"]["mounts_match"]
    audit = (ops.DATA / "audit.jsonl").read_text()
    published = json.dumps([rotated, created]) + audit + json.dumps(engine.status())
    assert "opk_" not in published and ops.digest(third.encode()) not in published
    assert [entry.name for entry in directory.iterdir()] == ["clients.json"]


def test_other_clients_are_never_changed(engine):
    migrate(engine)
    key("rotate")
    revoke()
    data = resources._read_registry(str(engine.registry.with_suffix("")))
    assert REVOKED in data["clients"]


def test_created_entries_match_the_openportfolio_format(engine):
    import re
    migrate(engine)
    key("rotate")
    entry = resources._read_registry(str(engine.registry.with_suffix("")))["clients"][-1]
    assert re.fullmatch(r"opk_[A-Za-z0-9_-]{43}", engine.token.read_text().strip())
    assert re.fullmatch(r"[a-z0-9][a-z0-9-]{1,47}", entry["keyId"])
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", entry["expiresAt"])
    assert set(entry) == resources.API_CLIENT_FIELDS


def test_first_key_creates_the_token_file(engine):
    migrate(engine)
    revoke()
    engine.token.unlink()
    key("create")
    assert engine.token.stat().st_mode & 0o777 == 0o600 and works(engine, engine.token.read_text().strip())


def test_guards_between_create_and_rotate(engine):
    with pytest.raises(ops.Rejected, match="move the API registry"):
        key("rotate")
    migrate(engine)
    with pytest.raises(ops.Rejected, match="active API key exists"):
        key("create")
    revoke()
    with pytest.raises(ops.Rejected, match="no active API key"):
        key("rotate")


def test_unaccepted_new_key_keeps_the_old_one_working(engine, monkeypatch):
    migrate(engine)
    direct = resources.portfolio_request
    monkeypatch.setattr(resources, "portfolio_request", lambda item, path, token=None: 401)
    with pytest.raises(ops.Rejected, match="not accepted"):
        key("rotate")
    monkeypatch.setattr(resources, "portfolio_request", direct)
    assert engine.token.read_text().strip() == TOKEN and works(engine, TOKEN)
    assert engine.status()["pending"] is None
    assert [row["keyId"] for row in clients(engine)] == [CLIENT["keyId"], REVOKED["keyId"]]


@pytest.mark.parametrize("count, accepted", [(31, True), (32, False)])
def test_rotation_at_the_capacity_limit(engine, count, accepted):
    data = json.loads(engine.registry.read_bytes())
    data["clients"] += [dict(CLIENT, id="fixture-%d" % i, keyId="fixture-%d" % i, tokenSha256=ops.digest(b"%d" % i))
                        for i in range(2, count)]
    engine.registry.write_bytes(ops.encode(data))
    file = migrate(engine) / "clients.json"
    before, info = file.read_bytes(), file.stat()
    if accepted:
        key("rotate")
        assert len(clients(engine)) == 32 and works(engine, engine.token.read_text().strip())
        return
    with pytest.raises(ops.Rejected, match="registry is full"):
        key("rotate")
    assert file.read_bytes() == before and file.stat().st_ino == info.st_ino
    assert engine.token.read_text().strip() == TOKEN and works(engine, TOKEN)


def test_revocation_during_a_rotation_wins(engine, monkeypatch):
    migrate(engine)
    install = resources._install_token
    state = {"done": False}

    def disturbed(ck, client, token):
        install(ck, client, token)
        if not state["done"]:
            state["done"] = True
            revoke()
            engine.sleep(6)

    monkeypatch.setattr(resources, "_install_token", disturbed)
    with pytest.raises(ops.Rejected, match="was revoked"):
        key("rotate")
    assert all(row["revoked"] for row in clients(engine))
    assert not works(engine, engine.token.read_text().strip())


@pytest.mark.parametrize("payload", [
    {"client": "unknown", "days": 90}, {"client": "ck-mcp-read", "days": 0}, {"client": "ck-mcp-read", "days": 401},
    {"client": "ck-mcp-read", "days": 90, "scopes": ["operations:prepare"]}, {"client": "ck-mcp-read"},
])
def test_no_other_client_scope_or_lifetime(engine, payload):
    migrate(engine)
    with pytest.raises(ops.Rejected):
        control.run("api-client-create", packet("api-client-create", "openportfolio", payload))


# ---------------------------------------------------------------- five seconds, always

@pytest.mark.parametrize("age", [0.0, 0.1, 2.5, 4.99])
@pytest.mark.parametrize("moved", [False, True])
def test_revocation_takes_effect_within_five_seconds(engine, age, moved):
    if moved:
        migrate(engine)
    engine.sleep(100)
    assert engine.portfolio_request(None, "/api/v1/summary", TOKEN) == 200
    engine.sleep(age)
    assert 0 <= revoke()["effective_after_seconds"] <= 5


@pytest.mark.parametrize("moment", ["candidate", "backup", "switch"])
@pytest.mark.parametrize("payload", [UPDATE, MIGRATION], ids=["update", "migration"])
def test_revocation_during_a_deployment(engine, monkeypatch, moment, payload):
    payload = json.loads(json.dumps(payload))
    if moment == "candidate":
        payload["units"] = [{"service": "openclaw", "source": {"build": "sha256:" + "3" * 64}, "profile": None,
                             "rollback": "hold"}] + payload["units"]
    state = engine.state()
    state["builds"] = {"openportfolio": "sha256:" + "2" * 64}
    control.save(state)
    original = getattr(ops, moment)
    revoked = []

    def disturbed(*args, **kwargs):
        if not revoked:
            revoked.append(revoke())
        return original(*args, **kwargs)

    monkeypatch.setattr(ops, moment, disturbed)
    result = control.run("release", packet("release", "*", payload))
    assert result["status"] == "completed", result
    assert revoked[0]["revoked"] == [CLIENT["keyId"]] and revoked[0]["effective_after_seconds"] <= 5
    assert not works(engine, TOKEN)
    assert engine.status()["services"]["openportfolio"]["registry"]["match"] is True


def test_revocation_while_a_migrated_service_is_held_reaches_both_layouts(engine):
    engine.on_start[PORTFOLIO] = unhealthy
    unit = dict(MIGRATION["units"][0], rollback="hold")
    assert control.run("release", packet("release", "*", {"units": [unit]}))["status"] == "held"
    revoke()
    for location in (str(engine.registry), str(engine.registry.with_suffix(""))):
        assert resources._read_registry(location)["clients"][0]["revoked"] is True


def test_revocation_works_with_drift_a_pending_operation_and_a_changed_platform(engine, monkeypatch):
    engine.items["synology-mcp"]["Id"] = "f" * 64
    state = engine.state()
    state["pending"] = {"service": "ck-mcp", "action": "promote", "operation": "x"}
    control.save(state)
    monkeypatch.setattr(control, "platform_id", lambda: "updated")
    assert revoke()["revoked"] == [CLIENT["keyId"]]
    assert engine.state() == state


def test_revocation_does_not_wait_for_the_deployment_lock(engine, monkeypatch, capsys, tmp_path):
    import fcntl
    held = os.open(str(ops.DATA / "lock"), os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(held, fcntl.LOCK_EX)
    expires = engine.status()["time"] + 600
    installation, payload = engine.status()["installation"], {"client": "ck-mcp-read"}

    def call(request):
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(ops.encode(request))))
        return control.main()

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(os, "environ", dict(os.environ))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(sys, "argv", ["control.py", "write"])
    mask = os.umask(0o077)
    try:
        assert call(dict(json.loads(packet("restart")), action="restart")) == 1
        assert call(dict(action="api-client-revoke", service="openportfolio", payload=payload, expires=expires,
                         approval=control.revocation(installation, payload, expires))) == 0
    finally:
        os.umask(mask)
        os.close(held)
    assert os.environ["HOME"] == str(ops.DATA)
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["result"]["revoked"] == [CLIENT["keyId"]]


def revocation_request(engine):
    status = engine.status()
    expires, payload = status["time"] + 600, {"client": "ck-mcp-read"}
    keys = resources.client_keys(status["services"]["openportfolio"]["registry"]["clients"], "ck-mcp-read")
    return ops.encode(dict(service="openportfolio", payload=payload, expires=expires,
                           approval=control.revocation(status["installation"], payload, expires, keys)))


@pytest.mark.parametrize("later", ["rotate", "revoke-create"])
def test_revocation_never_reaches_a_key_issued_after_its_plan(engine, later):
    migrate(engine)
    raw = revocation_request(engine)
    if later == "rotate":
        key("rotate")
    else:
        control.run("api-client-revoke", raw)
        key("create")
    fresh = engine.token.read_text().strip()
    file = engine.registry.with_suffix("") / "clients.json"
    before = file.read_bytes()
    with pytest.raises(ops.Rejected, match="create a new revocation plan"):
        control.run("api-client-revoke", raw)
    assert file.read_bytes() == before and works(engine, fresh)


def test_revocation_planned_before_a_running_rotation_is_refused_and_a_new_plan_wins(engine, monkeypatch):
    migrate(engine)
    old, install, seen = revocation_request(engine), resources._install_token, []

    def disturbed(ck, client, token):
        install(ck, client, token)
        if not seen:
            seen.append(True)
            with pytest.raises(ops.Rejected, match="keys changed"):
                control.run("api-client-revoke", old)
            control.run("api-client-revoke", revocation_request(engine))
            engine.sleep(6)

    monkeypatch.setattr(resources, "_install_token", disturbed)
    with pytest.raises(ops.Rejected, match="was revoked"):
        key("rotate")
    assert all(row["revoked"] for row in clients(engine))


def test_unrelated_client_change_keeps_a_revocation_valid(engine):
    raw = revocation_request(engine)
    data = json.loads(engine.registry.read_bytes())
    data["clients"].pop()
    resources._write_registry(str(engine.registry), data)
    assert control.run("api-client-revoke", raw)["result"]["revoked"] == [CLIENT["keyId"]]


def test_interrupted_revocation_can_be_repeated(engine, monkeypatch):
    """While a service is held two locations must be written. The same approval completes both."""
    engine.on_start[PORTFOLIO] = unhealthy
    unit = dict(MIGRATION["units"][0], rollback="hold")
    control.run("release", packet("release", "*", {"units": [unit]}))
    raw, write, seen = revocation_request(engine), resources._write_registry, []

    def interrupted(location, data):
        if seen:
            raise KeyboardInterrupt
        seen.append(location)
        write(location, data)

    monkeypatch.setattr(resources, "_write_registry", interrupted)
    with pytest.raises(KeyboardInterrupt):
        control.run("api-client-revoke", raw)
    monkeypatch.setattr(resources, "_write_registry", write)
    control.run("api-client-revoke", raw)
    for location in (str(engine.registry), str(engine.registry.with_suffix(""))):
        assert resources._read_registry(location)["clients"][0]["revoked"] is True
    assert engine.status()["services"]["openportfolio"]["registry"]["match"] is True


def test_revocation_needs_its_own_unexpired_approval(engine):
    for change in ({"approval": "0" * 64}, {"expires": 1}, {"payload": {"client": "other-client"}}):
        status = engine.status()
        payload, expires = {"client": "ck-mcp-read"}, status["time"] + 600
        request = dict(service="openportfolio", payload=payload, expires=expires,
                       approval=control.revocation(status["installation"], payload, expires))
        request.update(change)
        with pytest.raises(ops.Rejected):
            control.run("api-client-revoke", ops.encode(request))
    assert json.loads(engine.registry.read_bytes())["clients"][0] == CLIENT


# ---------------------------------------------------------------- foreign changes

def tamper(directory):
    data = json.loads((directory / "clients.json").read_bytes())
    data["clients"].append(dict(CLIENT, id="intruder", keyId="intruder-1", tokenSha256="1" * 64))
    resources._write_registry(str(directory), data)


def test_foreign_registry_change_blocks_deployments_until_reviewed(engine):
    directory = migrate(engine)
    raw = packet("release", "*", MIGRATION)
    tamper(directory)
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("release", raw)
    with pytest.raises(ops.Rejected, match=r"openportfolio \(registry\)"):
        control.run("release", packet("release", "*", MIGRATION))
    revoke()
    assert engine.status()["services"]["openportfolio"]["registry"]["match"] is False
    with pytest.raises(ops.Rejected, match="changed outside"):
        control.run("rollback", packet("rollback", "openportfolio"))
    raw = packet("accept", "openportfolio")
    assert clients(engine)[-1]["id"] == "intruder"
    control.run("accept", raw)
    assert engine.status()["services"]["openportfolio"]["registry"]["match"] is True


def test_acceptance_is_bound_to_the_reviewed_registry(engine):
    directory = migrate(engine)
    tamper(directory)
    raw = packet("accept", "openportfolio")
    data = json.loads((directory / "clients.json").read_bytes())
    data["clients"][-1]["scopes"] = ["operations:prepare"]
    resources._write_registry(str(directory), data)
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("accept", raw)


def test_foreign_registry_change_during_a_release_stops_it(engine, monkeypatch):
    directory = migrate(engine)
    original = ops.backup

    def backup(*args):
        original(*args)
        tamper(directory)

    monkeypatch.setattr(ops, "backup", backup)
    result = control.run("release", packet("release", "*", MIGRATION))
    assert result["status"] == "operator-required" and "registry" in result["reason"]


def test_own_revocation_keeps_an_approved_release_valid(engine):
    migrate(engine)
    raw = packet("release", "*", MIGRATION)
    revoke()
    assert control.run("release", raw)["status"] == "completed"


@pytest.mark.parametrize("damage", ["symlink", "hardlink", "mode", "content"])
def test_unsafe_registry_file_is_refused(engine, tmp_path, damage):
    file = migrate(engine) / "clients.json"
    if damage == "symlink":
        other = tmp_path / "other.json"
        file.rename(other)
        file.symlink_to(other)
    elif damage == "hardlink":
        os.link(str(file), str(tmp_path / "link"))
    elif damage == "mode":
        file.chmod(0o644)
    else:
        file.write_text("{")
    assert engine.status()["services"]["openportfolio"]["registry"]["safe"] is False
    with pytest.raises((ops.Rejected, OSError, ValueError)):
        key("rotate")


# ---------------------------------------------------------------- command line

def test_revocation_needs_no_status_round_trip(engine, monkeypatch):
    calls = []

    def invoke(settings, action, raw=b""):
        calls.append(action)
        return control.run(action, raw)

    monkeypatch.setattr(cli, "config", lambda: {})
    monkeypatch.setattr(cli, "invoke", invoke)
    command = ["api-client-revoke", "openportfolio", "--target", "ck-mcp-read"]
    monkeypatch.setattr(sys, "argv", ["cli", "plan", *command])
    plan = cli.main()
    calls.clear()
    monkeypatch.setattr(sys, "argv", ["cli", "apply", *command, "--approved", plan["plan"]])
    assert cli.main()["result"]["revoked"] == [CLIENT["keyId"]]
    assert calls == ["api-client-revoke"]
