"""Scope, integrity and recovery tests for the two fixed Claude deployment profiles."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
from types import SimpleNamespace

import pytest

from test_nas_deployment import control, ops, packet, system  # noqa: F401

resources = control.resources


@pytest.mark.parametrize("service, payload", [
    ("openclaw", {"claude_home": 1}),
    ("openclaw", {"claude_home": False}),
    ("openclaw", {"claude_home": True, "environment": {"PATH": "/evil"}}),
    ("openclaw", {"volumes": ["/:/home/node"]}),
    ("worker-mcp", {"claude_home": True}),
    ("ck-mcp", {"claude_model_policy": {"approved": {"other/model": {"runtime": "other"}}}}),
    ("worker-mcp", {"claude_model_policy": True}),
])
def test_scoped_profile_rejects_alternatives(service, payload):
    with pytest.raises(ops.Rejected):
        resources.validate_overlay(service, payload)


@pytest.mark.parametrize("service, key", [
    ("openclaw", "claude_home"), ("ck-mcp", "claude_model_policy"),
])
def test_scoped_profile_has_no_environment_or_compose_input(service, key):
    item = {}
    resources.overlay(service, item, {key: True})
    assert item == {}


@pytest.mark.parametrize("changes", [
    {}, {"Driver": "cifs"}, {"Scope": "global"},
    {"Options": {"type": "none", "device": "/", "o": "bind"}}, {"Labels": {}},
    {"Mountpoint": "/"}, {"Name": "alternate"},
])
def test_named_volume_requires_local_directory_identity(tmp_path, monkeypatch, changes):
    path = tmp_path / "volumes" / ops.CLAW_VOLUME / "_data"
    path.mkdir(parents=True)
    volume = dict(Name=ops.CLAW_VOLUME, Driver="local", Scope="local", Options=None,
                  Labels={ops.CLAW_VOLUME_LABEL: "installation"}, Mountpoint=str(path))
    volume.update(changes)
    def docker(*args):
        if args[:2] == ("volume", "ls"):
            return ops.CLAW_VOLUME
        if args[:2] == ("volume", "inspect"):
            return json.dumps([volume])
        assert args[0] == "info"
        return str(tmp_path)
    monkeypatch.setattr(ops, "docker", docker)
    if changes:
        with pytest.raises(ops.Rejected):
            ops.home_path("installation")
    else:
        assert ops.home_path("installation") == path
        with pytest.raises(ops.Rejected):
            ops.home_path("another")


def test_only_exact_policy_entries_are_generated():
    assert resources.CLAW_MODEL_POLICY == {"approved": {
        model: {"runtime": "claude-cli", "tested": True, "costApproved": True} for model in ops.CLAW_MODELS
    }}


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="CK policy must be managed by Linux root")
def test_ck_policy_is_fixed_root_owned_and_read_only(tmp_path, monkeypatch):
    monkeypatch.setattr(ops, "DATA", tmp_path)
    item = {"Mounts": [], "HostConfig": {}}
    resources.claude_policy_mount(item)
    mount, = item["Mounts"]
    path = Path(mount["Source"])
    assert mount["Destination"] == ops.CLAW_POLICY_TARGET and not mount["RW"]
    assert path.stat().st_uid == 0 and path.stat().st_mode & 0o777 == 0o444
    assert json.loads(path.read_bytes()) == resources.CLAW_MODEL_POLICY
    path.write_text("{}")
    with pytest.raises(ops.Rejected, match="unsafe Claude model policy"):
        resources.claude_policy_file()


@pytest.mark.parametrize("variable", [
    "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CONFIG_DIR",
])
def test_subscription_refuses_other_auth_sources(variable):
    env = [f"HOME={ops.CLAW_HOME}", f"PATH={ops.CLAW_HOME}/.local/bin:/usr/bin", f"{variable}=value"]
    with pytest.raises(ops.Rejected, match="authentication overrides"):
        ops.subscription_environment({"Env": env})


def ledger():
    return json.loads((ops.DATA / "state.json").read_text())


@pytest.mark.parametrize("tag_matches", [True, False])
def test_recover_candidate_born_before_checkpoint(system, monkeypatch, tag_matches):
    name = ops.SERVICES["openclaw"]
    old = system[name]
    saved_mounts = ops.mount_identity(old)
    old["State"].update(Status="exited", Running=False)
    system[name + "-nas-previous"] = old
    new = copy.deepcopy(old)
    new["Id"] = "new-container"
    new["Config"]["Labels"] = {ops.CUTOVER_LABEL: "operation" if tag_matches else "foreign"}
    system[name] = new
    state = ledger()
    state["previous"]["openclaw"] = old["Id"]
    state["previous_mounts"] = {"openclaw": saved_mounts}
    state["pending"] = {"service": "openclaw", "action": "configure", "cutover": "operation",
                        "candidate": new["Image"], "candidate_mounts": ops.mount_identity(new)}
    control.save(state)
    calls = []

    def rollback(service, prior, current, release, checkpoint):
        calls.append(current["Id"])
        system[name] = system.pop(name + "-nas-previous")
        checkpoint(prior["Id"])
    monkeypatch.setattr(ops, "rollback", rollback)
    raw = packet("rollback", "openclaw")
    if not tag_matches:
        with pytest.raises(ops.Rejected, match="unexpected replacement"):
            control.run("rollback", raw)
        assert not calls
    else:
        control.run("rollback", raw)
        assert calls == ["new-container"] and ledger()["pending"] is None
        assert ledger()["mounts"]["openclaw"] == saved_mounts


def test_recovery_after_rollback_rename_before_checkpoint(system):
    name = ops.SERVICES["openclaw"]
    prior = system[name]
    state = ledger()
    state["current"]["openclaw"] = "failed-candidate"
    state["previous"]["openclaw"] = prior["Id"]
    state["pending"] = {"service": "openclaw", "action": "rollback", "return_id": prior["Id"],
                        "return_mounts": ops.mount_identity(prior)}
    control.save(state)
    control.run("recover", packet("recover", "openclaw"))
    assert ledger()["pending"] is None and ledger()["current"]["openclaw"] == prior["Id"]
    assert "openclaw" not in ledger()["previous"]


def test_model_patch_uses_exact_gateway_compare_and_swap(monkeypatch):
    models = {}
    config = {"agents": {"defaults": {"models": models}}, "model": "untouched"}
    calls = []

    def rpc(_item, method, params=None):
        calls.append((method, params))
        if method == "config.get":
            return {"valid": True, "sourceConfig": config, "hash": "base"}
        if method == "config.schema.lookup":
            return {"reloadKind": "hot"}
        if method == "models.authStatus":
            return {"providers": [{"provider": "anthropic", "profiles": []}]}
        assert method == "config.patch"
        assert params["baseHash"] == "base"
        patch = json.loads(params["raw"])
        assert patch == {"agents": {"defaults": {"models": dict.fromkeys(ops.CLAW_MODELS, ops.CLAW_MODEL_ENTRY)}}}
        models.update(patch["agents"]["defaults"]["models"])

    monkeypatch.setattr(ops, "claw_rpc", rpc)
    with pytest.raises(ops.Rejected, match="changed since approval"):
        ops.claude_models({}, before="stale")
    assert len(calls) == 1
    ops.claude_models({}, before="base")
    assert set(models) == set(ops.CLAW_MODELS) and config["model"] == "untouched"


def test_status_exports_only_the_public_gateway_revision(monkeypatch):
    snapshot = {"valid": True, "hash": "hmac-sha256:v1:" + "a" * 43, "sourceConfig": {"secret": "value"}}
    monkeypatch.setattr(ops, "claw_rpc", lambda item, method: snapshot)
    assert ops.claude_config_revision({}) == snapshot["hash"]
    snapshot["hash"] = "value from configuration"
    assert ops.claude_config_revision({}) is None


def test_model_patch_refuses_separately_saved_anthropic_auth(monkeypatch):
    def rpc(_item, method, params=None):
        if method == "config.get":
            return {"valid": True, "hash": "base", "sourceConfig": {"agents": {"defaults": {}}}}
        assert method == "models.authStatus"
        return {"providers": [{"provider": "anthropic", "profiles": [{"type": "api_key"}]}]}

    monkeypatch.setattr(ops, "claw_rpc", rpc)
    with pytest.raises(ops.Rejected, match="separate Anthropic credential"):
        ops.claude_models({}, before="base")


def test_model_rollback_refuses_cron_references(monkeypatch):
    def rpc(_item, method, params=None):
        if method == "config.get":
            return {"valid": True, "hash": "base", "sourceConfig": {
                "agents": {"defaults": {"models": dict.fromkeys(ops.CLAW_MODELS, ops.CLAW_MODEL_ENTRY)}}
            }}
        if method == "config.schema.lookup":
            return {"reloadKind": "hot"}
        assert method == "cron.list"
        assert params["includeDisabled"] is True
        return {"jobs": [{"enabled": False, "payload": {"fallbacks": [ops.CLAW_MODELS[1]]}}]}

    monkeypatch.setattr(ops, "claw_rpc", rpc)
    with pytest.raises(ops.Rejected, match="referenced"):
        ops.claude_models({}, before="base", undo=True)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="initializer verifies Linux root ownership")
def test_home_initializer_recovers_partial_write_without_touching_other_data(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    binary_dir = home / ".local" / "bin"
    binary_dir.mkdir(mode=0o755, parents=True)
    (binary_dir / ".claude-part").write_bytes(b"interrupted bytes")
    binary = b"pinned Linux executable fixture"
    monkeypatch.setattr(ops, "CLAW_BINARY_SIZE", len(binary))
    monkeypatch.setattr(ops, "CLAW_BINARY_HASH", hashlib.sha256(binary).hexdigest())
    monkeypatch.setattr(ops, "home_path", lambda owner: home)
    monkeypatch.setattr(ops, "home_users", lambda: set())
    monkeypatch.setattr(ops, "DATA", tmp_path)
    monkeypatch.setattr(ops, "download_claude", lambda stream: stream.write(binary))
    ops.home_stage(home, "installation")
    assert (binary_dir / "claude").read_bytes() == binary
    assert (binary_dir / "claude").stat().st_mode & 0o777 == 0o555
    assert home.stat().st_uid == 1000 and home.stat().st_mode & 0o777 == 0o700
    assert not (binary_dir / ".claude-part").exists()
    monkeypatch.setattr(ops, "download_claude", lambda stream: pytest.fail("completed binary re-downloaded"))
    ops.home_stage(home, "installation")
    (home / ".claude" / "state.json").write_text("{}")
    with pytest.raises(ops.Rejected, match="already populated"):
        ops.home_stage(home, "installation")


def mark_backup(folder, targets):
    files = {path.name: sha(path) for path in folder.glob("*.tar")}
    (folder / "verified.json").write_bytes(ops.encode(
        {"targets": targets, "archives": files, "services": ["openclaw"]}))


@pytest.mark.skipif(os.name != "posix", reason="DSM archives use POSIX directory descriptors")
def test_openclaw_nested_mount_backup_and_isolated_restore(tmp_path, monkeypatch):
    monkeypatch.setattr(ops, "DATA", tmp_path)
    source_id, operation = "a" * 64, "b" * 64
    folder = tmp_path / source_id
    folder.mkdir()
    home = tmp_path / "home"
    config = home / ".openclaw"
    workspace = config / "workspace"
    auth = home / ".config" / "openclaw"
    targets = dict(zip((*ops.CLAW_DATA, ops.CLAW_HOME), (config, workspace, auth, home)))
    for path in targets.values():
        path.mkdir(parents=True, exist_ok=True)
    (workspace / "job.txt").write_text("job")
    (config / "openclaw.json").write_text("{}")
    (auth / "profile.txt").write_text("authentication fixture")
    claude = home / ".claude"
    claude.mkdir(mode=0o700)
    token = claude / ".credentials.json"
    token.write_text("synthetic OAuth fixture")
    token.chmod(0o600)
    (home / "info").write_text("home fixture")
    (home / "link").symlink_to("info")
    item = {
        "State": {"Running": False},
        "Mounts": [{"Type": "volume" if target == ops.CLAW_HOME else "bind", "Name": ops.CLAW_VOLUME,
                    "Source": str(path), "Destination": target, "Driver": "local", "RW": True}
                   for target, path in targets.items()],
    }
    # Production uses uid 1000. Verify the archive/restore under that UID or root.
    if os.getuid() == 0:
        os.chown(home, 1000, 1000)
        os.chown(token, 1000, 1000)
    elif os.getuid() != 1000:
        pytest.skip("test needs root or uid 1000")
    home.chmod(0o700)
    monkeypatch.setattr(ops, "home_path", lambda: home)
    monkeypatch.setattr(ops, "docker", lambda *args: "")
    inventory = ops.openclaw_archives(folder, item, {target: path.stat() for target, path in targets.items()})
    mark_backup(folder, inventory)
    with tarfile.open(folder / "data-0.tar") as archive:
        assert ".openclaw/workspace/job.txt" not in archive.getnames()
    with tarfile.open(folder / "data-3.tar") as archive:
        assert not any(name.startswith(("node/.openclaw", "node/.config/openclaw")) for name in archive.getnames())
        assert archive.getmember("node/.claude/.credentials.json").mode == 0o600
    resources.restore("openclaw", source_id, operation, SimpleNamespace(digest=sha))
    restored = tmp_path / ("restore-" + operation)
    assert (restored / "complete").is_file()
    assert (restored / "data-1/workspace/job.txt").read_text() == "job"
    assert (restored / "data-3/node/link").read_text() == "home fixture"
    secret = restored / "data-3/node/.claude/.credentials.json"
    assert secret.read_text() == token.read_text() and secret.stat().st_mode & 0o077 == 0
    assert (restored / "targets.json").is_file()


def test_restore_never_completes_when_member_descends_through_symlink(tmp_path, monkeypatch):
    monkeypatch.setattr(ops, "DATA", tmp_path)
    source_id, operation = "a" * 64, "b" * 64
    folder = tmp_path / source_id
    folder.mkdir()
    inventory = {}
    for index, target in enumerate(ops.CLAW_DATA):
        name = f"data-{index}.tar"
        inventory[name] = target
        root = target.rsplit("/", 1)[-1]
        with tarfile.open(folder / name, "w") as archive:
            data = b"data"
            member = tarfile.TarInfo(root + "/data")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
            if index == 0:
                for path in ("alias", "alias/child"):
                    alias = tarfile.TarInfo(root + "/" + path)
                    alias.type = tarfile.SYMTYPE
                    alias.linkname = "data"
                    archive.addfile(alias)
    mark_backup(folder, inventory)
    with pytest.raises(ops.Rejected, match="through a symlink"):
        resources.restore("openclaw", source_id, operation, SimpleNamespace(digest=sha))
    assert not (tmp_path / ("restore-" + operation) / "complete").exists()
