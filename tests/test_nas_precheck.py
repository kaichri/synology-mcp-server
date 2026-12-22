"""The precheck token mount for CK worker_status: narrow, read-only, plan-bound."""
import copy
import json
import os
import stat
import sys
from types import SimpleNamespace

import pytest

from test_nas_deployment import cli, container, control, ops, packet, system  # noqa: F401

resources = cli.resources
CK = "synology-mcp"
CONTENT = "PRECHECK-TOKEN-CONTENT-must-never-appear-0123456789"


@pytest.fixture
def ck(system, tmp_path, monkeypatch):
    """A ck-mcp container with the execute token bind and a separate precheck file."""
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    execute = secrets / "worker_mcp_token"
    execute.write_text("EXECUTE-TOKEN-CONTENT-0123456789")
    precheck = secrets / "worker_precheck_token"
    precheck.write_text(CONTENT)
    system[CK]["Mounts"].append({"Type": "bind", "Source": str(execute),
                                 "Destination": resources.EXECUTE_TARGET, "RW": False})
    meta = {str(execute): dict(ino=1, mode=0o100600), str(precheck): dict(ino=2, mode=0o100600)}

    def fake_lstat(path):
        entry = meta.get(str(path))
        if entry is None or not os.path.exists(str(path)):
            raise FileNotFoundError(str(path))
        return SimpleNamespace(st_mode=entry["mode"], st_uid=entry.get("uid", 10001),
                               st_gid=entry.get("gid", 10001), st_dev=7, st_ino=entry["ino"],
                               st_size=entry.get("size", os.path.getsize(str(path))), st_mtime_ns=0,
                               st_ctime_ns=0, st_nlink=entry.get("nlink", 1))

    monkeypatch.setattr(resources, "_lstat", fake_lstat)
    baseline = control.baseline()
    (ops.BASE / "baseline.json").write_bytes(ops.encode(baseline))
    state = json.loads((ops.DATA / "state.json").read_bytes())
    state["current"] = baseline["containers"]
    control.save(state)
    return SimpleNamespace(items=system, meta=meta, precheck=precheck, execute=execute)


def engine(ck, monkeypatch, calls):
    """Simulate Docker Engine 24 for the real switch: create derives Mounts from the spec."""
    def docker(*argv, **kwargs):
        calls.append(argv[:2])
        if argv[0] == "compose":
            return json.dumps({"services": {"ck-mcp": {}}})
        if argv[0] == "rename":
            ck.items[argv[2]] = ck.items.pop(next(k for k, v in ck.items.items() if v["Id"] == argv[1]))
        if argv[0] in ("stop", "start"):
            target = argv[-1]
            for value in ck.items.values():
                if value["Id"] == target:
                    value["State"]["Running"] = argv[0] == "start"
        return ""

    def inspect(name):
        found = ck.items.get(name) or next(v for v in ck.items.values() if v["Id"] == name)
        return copy.deepcopy(found)

    def engine_create(name, body):
        running = ck.items[name + "-nas-previous"]
        created = copy.deepcopy(running)
        created.update(Id="new-%d-%s" % (len(calls), name), Image=body["Image"])
        created["Config"]["Env"] = body["Env"]
        created["Mounts"] += [{"Type": "bind", "Source": m["Source"], "Destination": m["Target"],
                               "RW": not m["ReadOnly"]}
                              for m in body["HostConfig"].get("Mounts") or []
                              if m["Target"] not in {x["Destination"] for x in running["Mounts"]}]
        ck.items[name] = created
        return created["Id"]

    def runtime(profile):
        mounts = [dict(m, Mode="ro" if not m["RW"] else "rw") for m in ck.items[profile["container"]]["Mounts"]]
        return {"mounts": sorted(mounts, key=lambda m: m["Destination"]), "ports": {}, "networks": []}

    monkeypatch.setattr(ops, "docker", docker)
    monkeypatch.setattr(ops, "inspect", inspect)
    monkeypatch.setattr(ops, "engine_create", engine_create)
    monkeypatch.setattr(ops, "backup", lambda *args: calls.append(("backup",)))
    monkeypatch.setattr(resources, "ck_probe", lambda: [401, 200, 200])
    monkeypatch.setitem(sys.modules, "release", SimpleNamespace(
        healthy=lambda *a, **k: None, runtime=runtime))


PROFILE = {"environment": {"WORKER_MCP_PRECHECK_TOKEN_FILE": "/run/secrets/worker_precheck_token"}}


def test_configure_adds_only_the_readonly_precheck_mount(ck, monkeypatch):
    calls = []
    engine(ck, monkeypatch, calls)
    before = copy.deepcopy(ck.items[CK]["Mounts"])
    control.run("configure", packet("configure", "ck-mcp", PROFILE))
    item = ck.items[CK]
    assert "WORKER_MCP_PRECHECK_TOKEN_FILE=/run/secrets/worker_precheck_token" in item["Config"]["Env"]
    added = [m for m in item["Mounts"] if m not in before]
    assert added == [{"Type": "bind", "Source": str(ck.precheck),
                      "Destination": "/run/secrets/worker_precheck_token", "RW": False}]
    assert "WORKER_MCP_ADMIN_READ_TOKEN_FILE" not in str(item["Config"]["Env"])
    status = control.run("status", b"")
    service = status["services"]["ck-mcp"]
    assert service["managed"] and service["mounts_match"] and not status["pending"]
    assert service["precheck_token"]["configured"] and service["precheck_token"]["mounted"]
    # Later operations stay possible on the re-pinned container.
    control.run("backup", packet())
    # Rollback returns to the predecessor without the mount and its original pin.
    control.run("rollback", packet("rollback"))
    service = control.run("status", b"")["services"]["ck-mcp"]
    assert service["managed"] and service["mounts_match"]
    assert not any(m["Destination"] == resources.PRECHECK_TARGET for m in ck.items[CK]["Mounts"])


def test_reconfigure_with_mount_present_changes_no_mount(ck, monkeypatch):
    calls = []
    engine(ck, monkeypatch, calls)
    control.run("configure", packet("configure", "ck-mcp", PROFILE))
    mounts = copy.deepcopy(ck.items[CK]["Mounts"])
    control.run("configure", packet("configure", "ck-mcp", dict(
        PROFILE, environment=dict(PROFILE["environment"], WORKER_MCP_MAX_OUTPUT_TOKENS=2000))))
    assert ck.items[CK]["Mounts"] == mounts
    assert control.run("status", b"")["services"]["ck-mcp"]["mounts_match"]


def test_status_and_diagnose_never_contain_token_content(ck, monkeypatch):
    status = control.run("status", b"")
    report = status["services"]["ck-mcp"]["precheck_token"]
    assert report["present"] and report["private"] and report["separate"] and not report["mounted"]
    assert CONTENT not in ops.encode(status).decode()
    assert "EXECUTE-TOKEN" not in ops.encode(status).decode()
    monkeypatch.setattr(ops, "docker", lambda *a, **k: "2.20")
    monkeypatch.setattr(resources, "ck_probe", lambda: [401, 200, 200])
    monkeypatch.setattr(resources.subprocess, "run",
                        lambda *a, **k: SimpleNamespace(returncode=0, stdout=CONTENT.encode()))
    item = copy.deepcopy(ck.items[CK])
    item["HostConfig"].update(Memory=0, CpuShares=0)
    details = resources.diagnose("ck-mcp", item)
    assert details["precheck_token"]["present"] and "identity" not in details["precheck_token"]
    assert CONTENT not in json.dumps(details)


def test_plan_is_bound_to_the_token_file(ck, monkeypatch):
    calls = []
    engine(ck, monkeypatch, calls)
    raw = packet("configure", "ck-mcp", PROFILE)
    ck.meta[str(ck.precheck)]["ino"] = 3  # file replaced after the plan was approved
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("configure", raw)
    assert ("backup",) not in calls


@pytest.mark.parametrize("problem", ["missing", "group-readable", "world-readable", "same-inode", "hard-link",
                                     "foreign-owner", "not-regular", "too-small", "too-large"])
def test_unsafe_precheck_file_is_rejected_before_any_change(ck, monkeypatch, problem):
    calls = []
    engine(ck, monkeypatch, calls)
    entry = ck.meta[str(ck.precheck)]
    if problem == "missing":
        ck.precheck.unlink()
    elif problem == "group-readable":
        entry["mode"] = 0o100640
    elif problem == "world-readable":
        entry["mode"] = 0o100604
    elif problem == "same-inode":
        entry["ino"] = 1
    elif problem == "hard-link":
        entry["nlink"] = 2
    elif problem == "foreign-owner":
        entry["uid"] = 0
    elif problem == "not-regular":
        entry["mode"] = stat.S_IFLNK | 0o600
    elif problem == "too-small":
        entry["size"] = 3
    else:
        entry["size"] = 4096
    with pytest.raises(ops.Rejected, match="precheck token file"):
        control.run("configure", packet("configure", "ck-mcp", PROFILE))
    assert ("backup",) not in calls and not control.read_status()[0]["pending"]
    assert control.read_status()[1]["generation"] == 0


@pytest.mark.parametrize("service, environment", [
    ("ck-mcp", {"WORKER_MCP_PRECHECK_TOKEN_FILE": "/run/secrets/worker_mcp_token"}),
    ("ck-mcp", {"WORKER_MCP_PRECHECK_TOKEN_FILE": "/run/secrets/../etc/shadow"}),
    ("ck-mcp", {"WORKER_MCP_PRECHECK_TOKEN_FILE": "/run/secrets/worker_admin_read_token"}),
    ("ck-mcp", {"WORKER_MCP_ADMIN_READ_TOKEN_FILE": "/run/secrets/worker_precheck_token"}),
    ("ck-mcp", {"WORKER_MCP_ADMIN_WRITE_TOKEN_FILE": "/run/secrets/worker_precheck_token"}),
    ("ck-mcp", {"WORKER_MCP_ALLOW_ADMIN_WRITE": "true"}),
    ("ck-mcp", {"WORKER_MCP_ADMIN_READ_OPERATORS": "a" * 64}),
    ("ck-mcp", {"WORKER_MCP_TOKEN_FILE": "/run/secrets/worker_precheck_token"}),
    ("ck-mcp", {"WORKER_MCP_PRECHECK_TOKEN": "inline-secret-value"}),
    ("worker-mcp", {"WORKER_MCP_PRECHECK_TOKEN_FILE": "/run/secrets/worker_precheck_token"}),
])
def test_only_the_fixed_precheck_path_is_accepted(service, environment):
    with pytest.raises(ops.Rejected):
        resources.validate_overlay(service, {"environment": environment})


def test_fixed_precheck_path_is_accepted_for_ck_only():
    resources.validate_overlay("ck-mcp", PROFILE)


def test_precheck_requires_the_readonly_execute_bind(ck, monkeypatch):
    calls = []
    engine(ck, monkeypatch, calls)
    item = copy.deepcopy(ck.items[CK])
    item["Mounts"] = [m for m in item["Mounts"] if m["Destination"] != resources.EXECUTE_TARGET]
    item["Config"]["Env"].append("WORKER_MCP_PRECHECK_TOKEN_FILE=" + resources.PRECHECK_TARGET)
    with pytest.raises(ops.Rejected, match="execute token mount"):
        resources.precheck_mount("ck-mcp", item)
    writable = copy.deepcopy(ck.items[CK])
    next(m for m in writable["Mounts"] if m["Destination"] == resources.EXECUTE_TARGET)["RW"] = True
    writable["Config"]["Env"].append("WORKER_MCP_PRECHECK_TOKEN_FILE=" + resources.PRECHECK_TARGET)
    with pytest.raises(ops.Rejected, match="execute token mount"):
        resources.precheck_mount("ck-mcp", writable)


def test_precheck_mount_ignores_other_services_and_unset_env(ck):
    item = copy.deepcopy(ck.items[CK])
    assert resources.precheck_mount("ck-mcp", item) is None
    assert resources.precheck_mount("worker-mcp", item) is None
    assert item == ck.items[CK]


@pytest.mark.parametrize("change", ["other-target", "writable", "removed", "changed-source"])
def test_switch_rejects_any_other_mount_change(ck, monkeypatch, change):
    calls = []
    engine(ck, monkeypatch, calls)
    old = copy.deepcopy(ck.items[CK])
    if change == "other-target":
        old["Mounts"].append({"Type": "bind", "Source": str(ck.precheck),
                              "Destination": "/run/secrets/other", "RW": False})
    elif change == "writable":
        old["Mounts"].append({"Type": "bind", "Source": str(ck.precheck),
                              "Destination": resources.PRECHECK_TARGET, "RW": True})
    elif change == "removed":
        old["Mounts"] = [m for m in old["Mounts"] if m["Destination"] != resources.EXECUTE_TARGET]
    else:
        next(m for m in old["Mounts"] if m["Destination"] == "/data")["Source"] = "/elsewhere"
    with pytest.raises(ops.Rejected, match="mount"):
        ops.switch("ck-mcp", "sha256:" + "1" * 64, old, sys.modules["release"], lambda _: None)
    assert ("stop", "--time") not in calls


def test_switch_rejects_a_runtime_mount_that_differs_from_the_plan(ck, monkeypatch):
    calls = []
    engine(ck, monkeypatch, calls)
    release = sys.modules["release"]
    original = release.runtime
    def runtime(profile):
        result = original(profile)
        for mount in result["mounts"]:
            if mount["Destination"] == resources.PRECHECK_TARGET:
                mount["RW"] = True
        return result
    monkeypatch.setattr(release, "runtime", runtime)
    old = copy.deepcopy(ck.items[CK])
    old["Config"]["Env"].append("WORKER_MCP_PRECHECK_TOKEN_FILE=" + resources.PRECHECK_TARGET)
    resources.precheck_mount("ck-mcp", old)
    with pytest.raises(ops.Rejected, match="runtime bindings"):
        ops.switch("ck-mcp", "sha256:" + "1" * 64, old, release, lambda _: None)


def test_previous_mount_pin_survives_a_later_deploy(ck, monkeypatch):
    """configure (adds mount) -> deploy -> rollback returns to the configured container."""
    calls = []
    engine(ck, monkeypatch, calls)
    control.run("configure", packet("configure", "ck-mcp", PROFILE))
    configured = ck.items[CK]["Id"]
    monkeypatch.setattr(ops, "candidate", lambda *args: "sha256:" + "2" * 64)
    monkeypatch.setattr(ops, "context", lambda *args: b"")
    deploy = {"revision": "a" * 40, "files": {"server.py": "", "requirements.txt": ""}}
    control.run("deploy", packet("deploy", "ck-mcp", deploy))
    assert control.run("status", b"")["services"]["ck-mcp"]["mounts_match"]
    control.run("rollback", packet("rollback"))
    service = control.run("status", b"")["services"]["ck-mcp"]
    assert ck.items[CK]["Id"] == configured and service["managed"] and service["mounts_match"]


def test_switch_allowlist_contains_only_the_two_ck_bind_targets():
    assert ops.ADDABLE_BINDS == {"ck-mcp": {
        resources.PRECHECK_TARGET,
        resources.DEEPSEEK_KEY_TARGET,
        ops.CLAW_POLICY_TARGET,
        resources.OPENPORTFOLIO_READ_TARGET,
        resources.OPENPORTFOLIO_WRITE_TARGET,
    }}


def test_failed_rollback_after_configure_stays_recoverable(ck, monkeypatch):
    calls = []
    engine(ck, monkeypatch, calls)
    control.run("configure", packet("configure", "ck-mcp", PROFILE))
    release = sys.modules["release"]
    def unhealthy(*args, **kwargs):
        raise TimeoutError
    monkeypatch.setattr(release, "healthy", unhealthy)
    with pytest.raises(TimeoutError):
        control.run("rollback", packet("rollback"))
    service = control.run("status", b"")["services"]["ck-mcp"]
    assert service["managed"] and service["mounts_match"]
    monkeypatch.setattr(release, "healthy", lambda *a, **k: None)
    control.run("recover", packet("recover"))
    assert not control.read_status()[0]["pending"]


def test_token_file_swapped_during_cutover_is_detected(ck, monkeypatch):
    calls = []
    engine(ck, monkeypatch, calls)
    original = ops.switch
    def switch(*args, **kwargs):
        ck.meta[str(ck.precheck)]["ino"] = 9
        return original(*args, **kwargs)
    monkeypatch.setattr(ops, "switch", switch)
    with pytest.raises(ops.Rejected, match="precheck token file changed"):
        control.run("configure", packet("configure", "ck-mcp", PROFILE))
    assert control.read_status()[0]["pending"]["action"] == "configure"


def test_token_file_swapped_before_cutover_stops_before_switch(ck, monkeypatch):
    calls = []
    engine(ck, monkeypatch, calls)
    def backup(*args):
        calls.append(("backup",))
        ck.meta[str(ck.precheck)]["ino"] = 9
    monkeypatch.setattr(ops, "backup", backup)
    with pytest.raises(ops.Rejected, match="precheck token file changed"):
        control.run("configure", packet("configure", "ck-mcp", PROFILE))
    assert ("stop", "--time") not in calls


def test_status_tolerates_a_container_without_environment(ck):
    ck.items[CK]["Config"]["Env"] = None
    assert control.run("status", b"")["services"]["ck-mcp"]["precheck_token"]["configured"] is False


@pytest.mark.parametrize("value, accepted", [
    ("responses", True), ("ambiguous", True), ("distinct", False), ("other", False)])
def test_stop_is_only_trusted_with_the_completion_proof(value, accepted):
    """A worker that does not know "responses" refuses to start, so the value fails closed."""
    overlay = {"environment": {"WORKER_ROUTE_QWEN_STOP_SEMANTICS": value}}
    if accepted:
        resources.validate_overlay("worker-mcp", overlay)
    else:
        with pytest.raises(ops.Rejected):
            resources.validate_overlay("worker-mcp", overlay)


def test_update_is_bound_to_the_installed_release():
    """Keep the live generation-36 baseline fixed even as the new management files change."""
    expected = {
        "control.py": "d394d5026a3efa0c561490662c46e2c555e988e7d17ab25adfcd3fa8240ab183",
        "operations.py": "fbb2de5f4704a4603d40868deda6357c272e8add438ae164f2dfd61b27394c2b",
        "resources.py": "73739baafe099789a4053653142ec976bb31c178e17fee98672a0e8c998aa806",
        "backup.py": "0ad4d1d6677cd3b546b8457b301ea5bb9c527888bf387da331415bca41a31b11",
        "release.py": "08053864061241086fbfb73d31df34d12728c7d1b29f090fc804f5ee3b4ff28a",
        "ck-mcp.Dockerfile": "7c1375446b3f25a4c501404a3a6e3ca5dcb461d38c99211a7432a6bac0fecfc9",
        "worker-mcp.Dockerfile": "05ea2026e0b17603250af37b0634e5c3c86c345c822cefd9751db8e2573e3bf8",
        "openportfolio.Dockerfile": "9a68af0317fa9e2e8079de8f6552ca1e69de5e3aad014cba25dc0210be7c4310",
    }
    assert {name: cli.INSTALLED_ARTIFACTS[name] for name in expected} == expected


def test_update_manifest_matches_the_generation_36_baseline(monkeypatch):
    """A simulated live status with the installed generation-36 artifacts matches the pinned baseline."""
    files = {name: name.encode() for name in cli.INSTALLED_ARTIFACTS}
    new = {name: ops.digest(value) for name, value in files.items()}
    monkeypatch.setattr(cli, "release_files", lambda settings: files)
    monkeypatch.setattr(cli, "expected_artifacts", lambda settings: new)
    monkeypatch.setattr(cli, "invoke", lambda *args, **kwargs: pytest.fail("unexpected NAS access"))
    status = {
        "generation": 36, "installation": "i", "platform": "p", "integrity": True,
        "qualified": True, "pending": None, "artifacts": dict(cli.INSTALLED_ARTIFACTS),
    }
    manifest = cli.update_manifest({}, b"approved update request", status=status)
    assert manifest["old_matches_installed"] is True
    assert manifest["old"] == cli.INSTALLED_ARTIFACTS
    assert manifest["installed_artifacts"] == cli.INSTALLED_ARTIFACTS
    assert manifest["new"] == new
    assert manifest["status_snapshot"]["generation"] == 36


def test_ck_recipe_matches_canonical_dockerfile():
    recipe = (cli.HERE.parent / "Dockerfile").read_bytes().replace(b"\r\n", b"\n")
    assert ops.digest(recipe) == cli.RECIPES["ck-mcp"]


@pytest.mark.parametrize("current, previous, converts", [
    ("3-to-2", "3-to-2", False), ("3-to-2", None, True), (None, None, False), (None, "3-to-2", False)])
def test_worker_rollback_converts_the_ledger_only_for_an_older_schema(monkeypatch, current, previous, converts):
    """The conversion refuses an unresolved order, so it must not run between images that share a schema."""
    calls = []

    def docker(*args, **kwargs):
        calls.append(args[0] if args[0] != "run" else "downgrade")
        if args[0] == "run":
            raise ops.Rejected("open order")

    def item(identifier, label):
        return {"Id": identifier, "Image": "sha256:" + identifier, "Mounts": [
            {"Type": "volume", "Destination": "/data", "Source": "/volume/data"}],
            "Config": {"User": "10001:10001", "Env": [],
                       "Labels": {"worker-mcp.ledger-downgrade": label} if label else {}}}

    monkeypatch.setattr(ops, "docker", docker)
    release = type("Release", (), {"healthy": staticmethod(lambda *args, **kwargs: None)})
    run = lambda: ops.rollback("worker-mcp", item("old", previous), item("new", current), release, lambda _: None)
    if converts:
        with pytest.raises(ops.Rejected):
            run()
        assert calls == ["stop", "downgrade"]
    else:
        run()
        assert calls == ["stop", "rename", "rename", "start"]
