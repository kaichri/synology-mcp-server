"""Metadata-only inventory and cold-copy safety for the fixed OpenClaw home."""
import io
import json
import os
from copy import deepcopy
from pathlib import Path
import tarfile
from types import SimpleNamespace

import pytest

from test_nas_deployment import control, ops, system  # noqa: F401


def build_layer(entries=(), children_first=False):
    source = io.BytesIO()
    common = [
        ("home/node", tarfile.DIRTYPE, b"", 0o755, 1000),
        ("home/node/.config", tarfile.DIRTYPE, b"", 0o700, 1000),
        ("home/node/.bashrc", tarfile.REGTYPE, b"image profile", 0o644, 1000),
        ("home/node/.openclaw/config.json", tarfile.REGTYPE, b"MOUNTED-CONFIG", 0o600, 1000),
        ("home/node/.openclaw/workspace/job", tarfile.REGTYPE, b"MOUNTED-WORKSPACE", 0o600, 1000),
        ("home/node/.config/openclaw/auth", tarfile.REGTYPE, b"MOUNTED-AUTH", 0o600, 1000),
        ("outside/home/secret", tarfile.REGTYPE, b"OUTSIDE-HOME", 0o600, 0),
    ]
    members = [*common, *entries]
    with tarfile.open(fileobj=source, mode="w") as archive:
        for name, kind, value, mode, owner in reversed(members) if children_first else members:
            member = tarfile.TarInfo(name)
            member.type = kind
            member.mode = mode
            member.uid = member.gid = owner
            member.mtime = 100
            if member.isfile():
                member.size = len(value)
                archive.addfile(member, io.BytesIO(value))
            else:
                if member.issym() or member.islnk():
                    member.linkname = value.decode()
                archive.addfile(member)
    source.seek(0)
    return source


CODEX = [
    ("home/node/.codex", tarfile.DIRTYPE, b"", 0o700, 1000),
    ("home/node/.codex/auth.json", tarfile.REGTYPE, b"SYNTHETIC-CODEX-SECRET", 0o600, 1000),
    ("home/node/.codex/config.toml", tarfile.REGTYPE, b"model = 'fixture'\n", 0o640, 1000),
    ("home/node/.codex/session-auth", tarfile.SYMTYPE, b"auth.json", 0o777, 1000),
]
CODEX_DELTA = {"/home/node/.codex": "added", "/home/node/.codex/auth.json": "added",
               "/home/node/.codex/config.toml": "added", "/home/node/.codex/session-auth": "added",
               "/home/node/deleted": "deleted"}


def test_metadata_inventory_excludes_mounts_and_does_not_output_file_contents(monkeypatch):
    rows, blockers, proof = ops.analyze_home(build_layer(CODEX), CODEX_DELTA)
    assert not blockers and proof["/home/node/.codex/auth.json"] == ops.digest(b"SYNTHETIC-CODEX-SECRET")
    revision = "d" * 64
    monkeypatch.setattr(ops, "snapshot_home", lambda item: (revision, rows, blockers, proof, CODEX_DELTA))
    report = ops.openclaw_home_inventory({"Id": "c" * 64, "Image": "sha256:" + "a" * 64,
                                          "Mounts": [{"Destination": x} for x in ops.CLAW_DATA],
                                          "Config": {"User": "1000:1000", "Env": [
                                              "HOME=/home/node", "PATH=/home/node/.local/bin:/usr/bin"
                                          ]}})
    assert report["ready"] and report["revision"] == revision and report["excludedMounts"] == list(ops.CLAW_DATA)
    assert report["deleted"] == ["/home/node/deleted"]
    entries = {row["path"]: row for row in report["entries"]}
    assert entries["/home/node/.codex/auth.json"]["role"] == "codex-local-authentication"
    assert entries["/home/node/.codex/auth.json"]["mode"] == "0600"
    assert entries["/home/node/.codex/auth.json"]["uid"] == 1000
    assert entries["/home/node/.bashrc"]["origin"] == "image"
    assert entries["/home/node/.codex/session-auth"]["type"] == "symlink"
    assert "link_fingerprint" not in entries["/home/node/.codex/session-auth"]
    assert all(ops.home_path_in_scope(path) for path in entries)
    output = json.dumps(report)
    assert "SYNTHETIC-CODEX-SECRET" not in output and "MOUNTED-" not in output
    assert proof["/home/node/.codex/auth.json"] not in output


@pytest.mark.parametrize("member, reason", [
    (("home/node/.claude.json", tarfile.REGTYPE, b"fixture", 0o600, 1000), "preexisting-claude-path"),
    (("home/node/special", tarfile.FIFOTYPE, b"", 0o600, 1000), "unsupported-type-owner-or-mode"),
    (("home/node/setuid", tarfile.REGTYPE, b"x", 0o4755, 0), "unsupported-type-owner-or-mode"),
    (("home/node/out", tarfile.SYMTYPE, b"/etc", 0o777, 1000), "unsafe-symlink-or-entry"),
    (("home/node/reused", tarfile.LNKTYPE, b"home/node/.bashrc", 0o644, 1000), "unsupported-type-owner-or-mode"),
    (("home/node/.local", tarfile.SYMTYPE, b".config", 0o777, 1000), "unsafe-mount-or-cli-ancestor"),
])
def test_scope_conflicts_block_migration(member, reason):
    _, blockers, _ = ops.analyze_home(build_layer([member]), {})
    assert blockers["/" + member[0]] == reason


def test_disappearing_entry_fails_inventory():
    with pytest.raises(ops.Rejected, match="changed during export"):
        ops.analyze_home(build_layer(), {"/home/node/.codex/auth.json": "changed"})


def test_live_home_inventory_is_openclaw_read_only(system, monkeypatch):
    calls = []

    def inventory(item):
        calls.append(item["Id"])
        return {"ready": True, "entries": [], "revision": "4" * 64}

    monkeypatch.setattr(ops, "openclaw_home_inventory", inventory)
    assert control.run("home-inventory", b'{"service":"openclaw"}')["ready"]
    assert calls == [ops.SERVICES["openclaw"]]
    with pytest.raises(ops.Rejected):
        control.run("home-inventory", b'{"service":"ck-mcp"}')
    with pytest.raises(ops.Rejected):
        control.decode_request("write", b'{"action":"home-inventory","service":"openclaw"}')
    with pytest.raises(ops.Rejected):
        control.run("home-inventory", b'{"service":"openclaw","path":"/etc"}')
    assert len(calls) == 1


def test_scoped_profile_requires_valid_inventory_revision():
    resources = control.resources
    resources.validate_overlay("openclaw", {"claude_home": True, "home_revision": "a" * 64})
    with pytest.raises(ops.Rejected):
        resources.validate_overlay("openclaw", {"claude_home": True, "home_revision": "/etc"})
    with pytest.raises(ops.Rejected):
        resources.validate_overlay("openclaw", {"claude_home": True, "home_revision": "a" * 64, "skip": True})


def test_legacy_guard_remains_fail_closed(monkeypatch, system):
    item = system[ops.SERVICES["openclaw"]]
    item["Config"].update(User="1000:1000", Env=["HOME=/home/node", "PATH=/home/node/.local/bin:/usr/bin"])
    monkeypatch.setattr(ops, "home_changes", lambda cid: {"/home/node/.codex/auth.json": "added"})
    monkeypatch.setattr(ops, "home_path", lambda *args: pytest.fail("legacy guard allowed volume staging"))
    with pytest.raises(ops.Rejected, match="unmanaged state"):
        ops.prepare_home(item, "installation")


def test_cutover_migrates_after_final_stop_and_before_container_rename(tmp_path, monkeypatch, system):
    name = ops.SERVICES["openclaw"]
    home = tmp_path / "home"
    home.mkdir()
    old = system[name]
    planned = deepcopy(old)
    planned["Mounts"].append({"Type": "volume", "Name": ops.CLAW_VOLUME, "Driver": "local",
                              "Destination": ops.CLAW_HOME, "Source": str(home), "RW": True})
    planned["Config"]["Labels"] = {ops.CUTOVER_LABEL: "operation"}
    actions = []
    approved = {"installation": "i", "revision": "r", "container": old["Id"]}

    def docker(action, *args, **kwargs):
        assert action in ("stop", "rename", "start")
        actions.append(action)
        if action == "stop":
            system[name]["State"]["Running"] = False
        elif action == "rename":
            system[args[1]] = system.pop(name)
        else:
            system[name]["State"]["Running"] = True

    def copy_migration(original, plan, folder, pinned, roots):
        actions.append("copy")
        assert not original["State"]["Running"] and original["Id"] == old["Id"]
        assert set(roots) == set(ops.CLAW_DATA)
        assert plan == approved and folder == tmp_path and os.path.samestat(pinned, home.stat())
        assert not any(m["Destination"] == ops.CLAW_HOME for m in original["Mounts"])

    def create(container_name, spec, image, checkpoint):
        actions.append("create")
        assert container_name == name and image == old["Image"]
        candidate = deepcopy(planned)
        candidate["Id"] = "replacement"
        system[name] = candidate
        system[candidate["Id"]] = candidate
        checkpoint(candidate["Id"])
        return candidate["Id"]

    monkeypatch.setattr(ops, "home_path", lambda *args: home)
    monkeypatch.setattr(ops, "home_users", set)
    monkeypatch.setattr(ops, "docker", docker)
    monkeypatch.setattr(ops, "create", create)
    monkeypatch.setattr(ops, "copy_stopped_openclaw_home", copy_migration)
    release = SimpleNamespace(runtime=lambda profile: {"mounts": list(system[name]["Mounts"])},
                              healthy=lambda *args, **kwargs: actions.append("healthy"))
    ops.switch("openclaw", old["Image"], planned, release, lambda cid: actions.append("checkpoint"),
               approved, tmp_path)
    assert actions == ["stop", "copy", "rename", "create", "checkpoint", "start", "healthy"]
    assert system[name + "-nas-previous"]["Id"] == old["Id"]


def prepare_destination(path):
    path.mkdir(mode=0o700)
    os.chown(path, 1000, 1000)
    (path / ".claude").mkdir(mode=0o700)
    (path / ".local/bin").mkdir(parents=True)
    binary = path / ".local/bin/claude"
    binary.write_bytes(b"PINNED-CLI")
    binary.chmod(0o555)
    return binary


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0,
                    reason="migration preserves Unix ownership, requires test root")
def test_cold_archive_copies_exact_data_modes_and_owners_without_touching_mounts(tmp_path):
    home = tmp_path / "home"
    binary = prepare_destination(home)
    live_mount = tmp_path / "workspace"
    live_mount.mkdir()
    mounted_file = live_mount / "job"
    mounted_file.write_bytes(b"original mounted file")
    tar_path = tmp_path / "private-home.tar"
    with tarfile.open(tar_path, "w") as destination:
        rows, blockers, proof = ops.analyze_home(build_layer(CODEX, children_first=True), CODEX_DELTA, destination)
    assert not blockers
    assert b"MOUNTED-" not in tar_path.read_bytes()
    ops.migrate_home_archive(tar_path, home, rows, proof, home.stat())
    secret = home / ".codex/auth.json"
    assert secret.read_bytes() == b"SYNTHETIC-CODEX-SECRET"
    assert (secret.stat().st_uid, secret.stat().st_gid, secret.stat().st_mode & 0o777) == (1000, 1000, 0o600)
    assert (home / ".codex/session-auth").is_symlink()
    assert (home / ".codex/session-auth").read_bytes() == secret.read_bytes()
    assert mounted_file.read_bytes() == b"original mounted file"
    assert not (home / ".openclaw").exists() and not (home / ".config/openclaw").exists()
    assert (home / ".bashrc").read_bytes() == b"image profile"
    assert binary.read_bytes() == b"PINNED-CLI" and binary.stat().st_mode & 0o777 == 0o555
    assert home.stat().st_mode & 0o777 == 0o700


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="requires root-owned private volume fixture")
def test_migration_refuses_replaced_volume_before_writing(tmp_path):
    home = tmp_path / "home"
    prepare_destination(home)
    pinned = home.stat()
    home.rename(tmp_path / "former-home")
    prepare_destination(home)
    tar_path = tmp_path / "private-home.tar"
    with tarfile.open(tar_path, "w") as destination:
        rows, _, proof = ops.analyze_home(build_layer(CODEX), CODEX_DELTA, destination)
    with pytest.raises(ops.Rejected, match="volume identity changed"):
        ops.migrate_home_archive(tar_path, home, rows, proof, pinned)
    assert not (home / ".codex").exists()
