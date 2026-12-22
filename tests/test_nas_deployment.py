"""Exercise the actual CLI and installed operation contract with synthetic services."""
import ast
import base64
import copy
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1] / "nas-admin"
sys.path.insert(0, str(ROOT))
import local_cli as cli

ops = cli.ops
control = cli.control


def container(name="example"):
    return {
        "Id": name, "Image": "sha256:" + "1" * 64, "RestartCount": 0,
        "Config": {"Hostname": name, "Image": "test", "User": "10001:10001", "Env": ["TOKEN=secret"],
                   "Healthcheck": {"Test": ["CMD", "true"]}},
        "State": {"Status": "running", "Running": True, "Health": {"Status": "healthy"},
                  "OOMKilled": False, "ExitCode": 0},
        "Mounts": [{"Type": "volume", "Destination": "/data", "Source": "/vol", "RW": True}],
        "NetworkSettings": {"Networks": {"primary": {}, "ck-worker-internal": {"Aliases": ["test"]}}},
        "HostConfig": {"NetworkMode": "primary", "IpcMode": "private",
                       "SecurityOpt": ["no-new-privileges:true"], "PortBindings": {},
                       "RestartPolicy": {"Name": "unless-stopped"}},
    }


@pytest.fixture
def system(tmp_path, monkeypatch):
    base = tmp_path / "ops"
    base.mkdir()
    data = tmp_path / "data"
    data.mkdir()
    (data / "installed").touch()
    (base / "policy").write_text("policy")
    monkeypatch.setattr(ops, "BASE", base)
    monkeypatch.setattr(ops, "DATA", data)
    monkeypatch.setattr(control, "POLICY", base / "policy")
    monkeypatch.setattr(control, "platform_id", lambda: "v1")
    for service in ops.SOURCE:
        (base / (service + ".Dockerfile")).write_text("FROM fixed")
    items = {name: container(name) for name in ops.SERVICES.values()}
    for name, item in items.items():
        # A readable data volume. An unreadable one counts as unknown and blocks a rollback.
        volume = tmp_path / ("data-" + name)
        volume.mkdir()
        item["Mounts"][0]["Source"] = str(volume)
    claw = items["openclaw-gateway"]
    claw["Mounts"] = []
    for i, dest in enumerate(ops.CLAW_DATA):
        path = tmp_path / str(i)
        path.mkdir()
        claw["Mounts"].append(dict(Type="bind", RW=True, Destination=dest, Source=str(path)))
    monkeypatch.setattr(ops, "names", lambda: set(items))
    monkeypatch.setattr(ops, "inspect", lambda name: copy.deepcopy(items[name]))
    monkeypatch.setattr(ops, "home_state", lambda installation: {"present": False})
    monkeypatch.setitem(sys.modules, "release", SimpleNamespace(healthy=lambda *a, **k: None))
    monkeypatch.setitem(sys.modules, "backup", SimpleNamespace())
    baseline = control.baseline()
    (base / "baseline.json").write_bytes(ops.encode(baseline))
    state = dict(generation=0, pending=None, current=baseline["containers"], previous={}, failed={})
    # Windows cannot fsync directory handles. Keep real JSON state and audit files.
    if sys.platform == "win32":
        monkeypatch.setattr(control, "save", lambda value: (data / "state.json").write_bytes(ops.encode(value)))
    control.save(state)
    return items


def packet(action="backup", service="ck-mcp", payload=None):
    status, _ = control.read_status()
    expires = status["time"] + 600
    return ops.encode(dict(service=service, payload=payload, expires=expires,
                           approval=control.approval(status, action, service, payload, expires)))


def test_status_filtered_and_read_only(system):
    status = control.run("status", b"")
    assert set(status["services"]) == set(ops.SERVICES)
    assert status["qualified"]
    assert status["artifacts"]["ck-mcp.Dockerfile"] == ops.digest(b"FROM fixed")
    assert b"secret" not in ops.encode(status)
    assert "secret" not in (ops.DATA / "audit.jsonl").read_text()
    assert status["generation"] == 0


@pytest.mark.parametrize("field", ["service", "approval", "payload", "script"])
def test_stale_or_extra_input(system, field):
    data = json.loads(packet())
    data[field] = "worker-mcp"
    with pytest.raises(ops.Rejected):
        control.run("backup", ops.encode(data))


@pytest.mark.parametrize("raw", [b"", b"{}", b"x" * (ops.MAX_REQUEST + 1)],
                         ids=["empty", "no-fields", "oversize"])
def test_bad_request(system, raw):
    with pytest.raises(ValueError):
        control.run("backup", raw)


def test_state_drift(system):
    before = packet()
    system["synology-mcp"]["RestartCount"] += 1
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("backup", before)


@pytest.mark.parametrize("change", ["platform", "library", "mount"])
def test_drift_blocks_even_fresh_plan(system, change, monkeypatch, tmp_path):
    if change == "platform":
        monkeypatch.setattr(control, "platform_id", lambda: "v2")
    elif change == "library":
        (ops.BASE / "release.py").write_text("changed")
    else:
        system["synology-mcp"]["Mounts"][0]["Source"] = "/another"
    with pytest.raises(ops.Rejected):
        control.run("backup", packet())


@pytest.mark.parametrize("key", ["Privileged", "Devices", "VolumesFrom", "CapAdd", "PidMode", "Links"])
def test_unsafe_host_features(key):
    item = container()
    item["HostConfig"][key] = True
    with pytest.raises(ops.Rejected):
        ops.recipe("ck-mcp", item)


@pytest.mark.parametrize("filename", ["Dockerfile", "../x.py", "config.env", "foo/.env", "x.py\n", "-x.py"])
def test_no_user_launcher_or_path(system, filename):
    payload = {"revision": "a" * 40, "files": {"server.py": "", "requirements.txt": "", filename: ""}}
    with pytest.raises(ops.Rejected):
        control.run("deploy", packet("deploy", payload=payload))


@pytest.mark.parametrize("service", ["ck-mcp", "worker-mcp"])
def test_only_regular_sources_and_pinned_recipe(system, service):
    files = (["server.py", "requirements.txt", "search_usage.py", "search_providers.py",
              "search_router.py", "search_merge.py", "openportfolio_client.py"] if service == "ck-mcp"
             else ["cmd/worker-mcp/main.go", "go.mod", "go.sum"])
    payload = {"revision": "a" * 40, "files": {name: "eA==" for name in files}}
    data = ops.context(service, payload)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        assert all(m.isfile() for m in archive)
        assert archive.extractfile("Dockerfile").read() == b"FROM fixed"


@pytest.mark.parametrize("value", ["latest", "a" * 64, "other@sha256:" + "a" * 64, "--help"])
def test_openclaw_requires_digest(system, value):
    with pytest.raises(ops.Rejected):
        control.run("deploy", packet("deploy", "openclaw", value))


def test_backup_replay_and_audit(system, monkeypatch):
    calls = []
    monkeypatch.setattr(ops, "backup", lambda *args: calls.append(args))
    raw = packet()
    result = control.run("backup", raw)
    assert result["operation"] in (ops.DATA / "audit.jsonl").read_text()
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("backup", raw)
    assert len(calls) == 1


def test_audit_failure_prevents_write(system, monkeypatch):
    def fail(**event):
        raise OSError("disk full")
    monkeypatch.setattr(control, "event", fail)
    with pytest.raises(OSError):
        control.run("backup", packet())
    assert control.read_status()[1]["generation"] == 0


def test_interrupted_backup_recovery(system, monkeypatch):
    def fail(*args):
        raise TimeoutError
    monkeypatch.setattr(ops, "backup", fail)
    with pytest.raises(TimeoutError):
        control.run("backup", packet())
    with pytest.raises(ops.Rejected, match="unresolved"):
        control.run("backup", packet())
    control.run("recover", packet("recover"))
    assert not control.read_status()[0]["pending"]


def test_engine24_attaches_secondary_network(monkeypatch):
    calls = []
    monkeypatch.setattr(ops, "engine_create", lambda name, body: calls.append(body) or "new")
    monkeypatch.setattr(ops, "docker", lambda *argv: calls.append(argv))
    checkpoints = []
    ops.create("example", ops.recipe("ck-mcp", container()), "sha256:" + "1" * 64, checkpoints.append)
    assert checkpoints == ["new"]
    assert list(calls[0]["NetworkingConfig"]["EndpointsConfig"]) == ["primary"]
    assert calls[1] == ("network", "connect", "--alias", "test", "--", "ck-worker-internal", "new")


@pytest.mark.parametrize("fail_health", [True, False])
def test_deploy_then_explicit_rollback(system, monkeypatch, fail_health):
    calls = []
    def switch(service, image, old, release, checkpoint):
        system["openclaw-gateway-nas-previous"] = old
        old["State"]["Running"] = False
        current = system["openclaw-gateway"]
        current.update(Id="new", Image=image)
        checkpoint("new")
        calls.append("switch")
        if fail_health:
            raise TimeoutError

    def rollback(service, saved, current, release, checkpoint):
        calls.append("rollback")
        system["openclaw-gateway"] = system.pop("openclaw-gateway-nas-previous")
        checkpoint(saved["Id"])

    monkeypatch.setattr(ops, "candidate", lambda *args: "sha256:" + "2" * 64)
    monkeypatch.setattr(ops, "backup", lambda *args: calls.append("backup"))
    monkeypatch.setattr(ops, "switch", switch)
    monkeypatch.setattr(ops, "rollback", rollback)
    raw = packet("deploy", "openclaw", "sha256:" + "3" * 64)
    if fail_health:
        with pytest.raises(TimeoutError):
            control.run("deploy", raw)
    else:
        control.run("deploy", raw)
    assert calls == ["backup", "switch"]
    control.run("rollback", packet("rollback", "openclaw"))
    assert calls[-1] == "rollback"
    assert not control.read_status()[0]["pending"]


def test_cli_refuses_unapproved_apply(monkeypatch):
    monkeypatch.setattr(cli, "config", lambda: {})
    monkeypatch.setattr(sys, "argv", ["cli", "apply", "backup", "ck-mcp"])
    calls = []
    def invoke(settings, action):
        calls.append(action)
        return {"services": {"ck-mcp": {}}}
    monkeypatch.setattr(cli, "invoke", invoke)
    with pytest.raises(ops.Rejected, match="approval"):
        cli.main()
    assert calls == ["status"]


def test_noninteractive_transport(monkeypatch):
    settings = dict(SSH_KEY="existing", NAS_HOST="example", ADMIN_USER="operator",
                    KNOWN_HOSTS="pinned", NAS_PORT="22")
    def run(argv, **kwargs):
        assert argv[-1] == "/usr/bin/sudo -k -n -- /usr/local/lib/nas-ops/write"
        assert "StrictHostKeyChecking=yes" in argv and "-T" in argv and "BatchMode=yes" in argv
        assert json.loads(kwargs["input"]) == {"action": "backup"}
        return subprocess.CompletedProcess(argv, 0, stdout=b"{}")
    monkeypatch.setattr(subprocess, "run", run)
    cli.invoke(settings, "backup")


def test_installation_bundle_and_pins(tmp_path, monkeypatch):
    for name in cli.LAUNCHERS:
        (tmp_path / name).write_bytes(b"fixture")
        monkeypatch.setitem(cli.LAUNCHERS, name, ops.digest(b"fixture"))
    monkeypatch.setattr(cli, "git", lambda *args: b"recipe")
    for name in cli.RECIPES:
        monkeypatch.setitem(cli.RECIPES, name, ops.digest(b"recipe"))
    data = cli.bundle({"LAUNCHERS": tmp_path})
    ast.parse(data, feature_version=(3, 8))
    ast.parse((ROOT / "install" / "update.py").read_bytes(), feature_version=(3, 8))
    for module in (ROOT / "nas_side").glob("*.py"):
        ast.parse(module.read_bytes(), feature_version=(3, 8))
    assert b'NOPASSWD: NOSETENV: %s ""' in data
    assert b"-ISB" in data
    (tmp_path / "release.py").write_bytes(b"tamper")
    with pytest.raises(ops.Rejected):
        cli.bundle({"LAUNCHERS": tmp_path})


@pytest.mark.parametrize("changes", [
    {"privileged": True}, {"environment": {"LD_PRELOAD": "/tmp/plugin"}},
    {"environment": {"WORKER_MAX_OUTPUT_TOKENS": True}}, {"mem_limit": -1},
    {"volumes": ["/:/host"]}, {"command": ["python"]}, {"network_mode": "host"},
    {"environment": {"WORKER_LOCAL_MODEL": "${FILE}"}},
])
def test_compose_policy(system, changes):
    with pytest.raises(ops.Rejected):
        control.run("configure", packet("configure", "worker-mcp", changes))


def worker_route_environment():
    return {
        "WORKER_ROUTES": "qwen,glm,openrouter",
        "WORKER_CONFIG_FILE": "/data/worker-overrides.json",
        "WORKER_REQUEST_LIMIT_USD": "0.05",
        "WORKER_MONTH_LIMIT_USD": "10",
        "WORKER_ROUTE_QWEN_KIND": "local",
        "WORKER_ROUTE_QWEN_ENABLED": "true",
        "WORKER_ROUTE_QWEN_POOL": "true",
        "WORKER_ROUTE_QWEN_PRIORITY": "10",
        "WORKER_ROUTE_QWEN_BASE_URL": "http://192.168.10.10:18080/v1",
        "WORKER_ROUTE_QWEN_MODEL": "Qwen3.8-Flash-Next NVIDIA-NVFP4",
        "WORKER_ROUTE_QWEN_CONTEXT_TOKENS": "262144",
        "WORKER_ROUTE_QWEN_STOP_SEMANTICS": "ambiguous",
        "WORKER_ROUTE_GLM_KIND": "local",
        "WORKER_ROUTE_GLM_ENABLED": "true",
        "WORKER_ROUTE_GLM_POOL": "true",
        "WORKER_ROUTE_GLM_PRIORITY": "10",
        "WORKER_ROUTE_GLM_BASE_URL": "http://192.168.10.10:18080/v1",
        "WORKER_ROUTE_GLM_MODEL": "glm-5.3-flash",
        "WORKER_ROUTE_GLM_CONTEXT_TOKENS": "132096",
        "WORKER_ROUTE_OPENROUTER_KIND": "openrouter",
        "WORKER_ROUTE_OPENROUTER_ENABLED": "true",
        "WORKER_ROUTE_OPENROUTER_POOL": "true",
        "WORKER_ROUTE_OPENROUTER_PRIORITY": "20",
        "WORKER_ROUTE_OPENROUTER_OR_BASE_URL": "https://openrouter.ai/api/v1",
        "WORKER_ROUTE_OPENROUTER_OR_API_KEY_FILE": "/run/secrets/openrouter_api_key",
        "WORKER_ROUTE_OPENROUTER_OR_MODEL": "@preset/worker-cloud",
        "WORKER_ROUTE_OPENROUTER_OR_SUBPROVIDER": "deepinfra",
        "WORKER_ROUTE_OPENROUTER_OR_PRICE_INPUT_NANO_PER_MTOK": "300000000",
        "WORKER_ROUTE_OPENROUTER_OR_PRICE_OUTPUT_NANO_PER_MTOK": "1200000000",
        "WORKER_ROUTE_OPENROUTER_OR_INPUT_OVERHEAD_TOKENS": "64",
        "WORKER_ROUTE_OPENROUTER_OR_MAX_OUTPUT_TOKENS": "2000",
        "WORKER_ROUTE_OPENROUTER_OR_CALL_TIMEOUT_MS": "30000",
        "WORKER_ROUTE_OPENROUTER_OR_VERIFY_SUBPROVIDER": "true",
        "WORKER_ROUTE_OPENROUTER_OR_ALLOW_INSECURE": "false",
    }


def test_worker_route_policy_accepts_mvp_configuration():
    env = worker_route_environment()
    env["WORKER_PROFILE_QUALITY"] = ""
    cli.resources.validate_overlay("worker-mcp", {"environment": env})


@pytest.mark.parametrize("change", [
    {"WORKER_ROUTES": "qwen,qoder"},
    {"WORKER_ROUTE_QWEN_KIND": "openrouter"},
    {"WORKER_ROUTE_OPENROUTER_OR_API_KEY": "sk-not-allowed"},
    {"WORKER_ROUTE_OPENROUTER_OR_API_KEY_FILE": "/etc/passwd"},
    {"WORKER_ROUTE_QWEN_BASE_URL": "http://8.8.8.8:18080/v1"},
    {"WORKER_ROUTE_OPENROUTER_OR_ALLOW_INSECURE": "true"},
    {"WORKER_ROUTE_OPENROUTER_OR_MODEL": "deepseek/\ninvalid"},
    {"WORKER_ROUTE_QWEN_PRIORITY": "-1"},
    {"WORKER_CONFIG_FILE": "/data/../etc/passwd"},
    {"WORKER_MONTH_LIMIT_USD": "0"},
    {"WORKER_PROFILE_QUALITY": "standard"},
])
def test_worker_route_policy_rejects_unsafe_values(change):
    env = worker_route_environment()
    env.update(change)
    with pytest.raises(ops.Rejected):
        cli.resources.validate_overlay("worker-mcp", {"environment": env})


def test_worker_route_policy_does_not_apply_to_ck():
    with pytest.raises(ops.Rejected):
        cli.resources.validate_overlay("ck-mcp", {"environment": {"WORKER_ROUTES": "qwen"}})


def test_model_probe_routes_and_legacy(monkeypatch):
    import resources

    catalogs = {
        ("192.168.10.10", 18080): ["Qwen3.8-Flash-Next NVIDIA-NVFP4"],
    }

    class Response:
        def __init__(self, status, body):
            self.status = status
            self.body = body

        def read(self, _limit):
            return self.body

    class Connection:
        def __init__(self, host, port, timeout=5):
            self.host, self.port = host, port

        def request(self, method, path):
            assert method == "GET" and path == "/v1/models"

        def getresponse(self):
            models = catalogs.get((self.host, self.port))
            if models is None:
                return Response(503, b"")
            return Response(200, json.dumps({"data": [{"id": model} for model in models]}).encode())

        def close(self):
            pass

    monkeypatch.setattr(resources.http.client, "HTTPConnection", Connection)
    env = worker_route_environment()
    assert resources.model_probe(env) == "available"
    assert resources.model_statuses(env) == {"qwen": "available", "glm": "missing"}

    catalogs[("192.168.10.10", 18080)] = ["glm-5.3-flash"]
    assert resources.model_probe(env) == "available"
    assert resources.model_statuses(env) == {"qwen": "missing", "glm": "available"}

    catalogs.clear()
    assert resources.model_probe(env) == "unavailable"
    legacy = {"WORKER_LOCAL_BASE_URL": "http://192.168.10.10:18080/v1",
              "WORKER_LOCAL_MODEL": "Qwen3.8-Flash-Next NVIDIA-NVFP4"}
    assert resources.model_probe(legacy) == "unavailable"
    catalogs[("192.168.10.10", 18080)] = ["Qwen3.8-Flash-Next NVIDIA-NVFP4"]
    assert resources.model_probe(legacy) == "available"


def test_worker_ledger_reports_aggregate_open_states(tmp_path):
    import resources

    database = tmp_path / "worker.sqlite3"
    with sqlite3.connect(str(database)) as db:
        db.executescript("""
            CREATE TABLE schema_version(version INTEGER, applied_at TEXT);
            INSERT INTO schema_version VALUES (3, 'now');
            CREATE TABLE requests(id INTEGER PRIMARY KEY, status TEXT);
            INSERT INTO requests VALUES (1, 'completed'), (2, 'unresolved'), (3, 'in_progress');
            CREATE TABLE attempts(id INTEGER PRIMARY KEY, state TEXT);
            INSERT INTO attempts VALUES (1, 'booked'), (2, 'held'), (3, 'reserved');
            CREATE TABLE reservations(id INTEGER PRIMARY KEY, state TEXT);
            INSERT INTO reservations VALUES (1, 'booked'), (2, 'held');
            CREATE TABLE route_blocks(id INTEGER PRIMARY KEY, active INTEGER);
            INSERT INTO route_blocks VALUES (1, 1), (2, 0);
            CREATE TABLE events(id INTEGER PRIMARY KEY, kind TEXT);
            INSERT INTO events VALUES (1, 'rejection'), (2, 'rejection'), (3, 'duplicate');
        """)
    item = {"Mounts": [{"Type": "volume", "Destination": "/data", "Source": str(tmp_path)}]}
    result = resources.worker_ledger(item, {"WORKER_DB_PATH": "/data/worker.sqlite3"})
    assert result["available"] is True and result["schema"] == 3
    assert result["requests"] == {"completed": 1, "unresolved": 1, "in_progress": 1}
    assert result["attempts"] == {"booked": 1, "held": 1, "reserved": 1}
    assert result["reservations"] == {"booked": 1, "held": 1}
    assert result["active_blocks"] == 1
    assert result["events"] == {"rejection": 2, "duplicate": 1}


def test_worker_secret_status_reports_metadata_without_content(tmp_path):
    import resources

    key = tmp_path / "openrouter_api_key"
    key.write_text("not-a-real-secret")
    item = {"Mounts": [{"Type": "bind", "Destination": "/run/secrets", "Source": str(tmp_path)}]}
    env = {"WORKER_ROUTE_OPENROUTER_OR_API_KEY_FILE": "/run/secrets/openrouter_api_key"}
    result = resources.secret_status(env, item)
    assert result["present"] is True and result["regular"] is True
    assert result["mode"].startswith("0o")
    assert "not-a-real-secret" not in json.dumps(result)


def test_export_image_returns_prepared_archive_and_labels(monkeypatch):
    import resources

    archive = b"docker-save-archive"
    image_id = "sha256:" + "a" * 64

    class Completed:
        stdout = archive

    monkeypatch.setattr(resources.subprocess, "run", lambda *args, **kwargs: Completed())
    monkeypatch.setattr(ops, "docker", lambda *args, **kwargs: json.dumps([{
        "Id": image_id, "Created": "2026-12-16T00:00:00Z", "Architecture": "amd64",
        "Os": "linux", "Size": 1234,
        "Config": {"Labels": {
            "org.opencontainers.image.revision": "919caec",
            "org.opencontainers.image.version": "git-919caec2b692",
            "worker-mcp.ledger-downgrade": "3-to-2",
            "com.docker.compose.project": "not-exposed",
        }},
    }]))
    result = resources.image_export("worker-mcp", {
        "builds": {"worker-mcp": image_id}, "services": {}})
    assert result["image"] == image_id and result["source"] == "prepared"
    assert base64.b64decode(result["archive_base64"]) == archive
    assert result["archive_sha256"] == ops.digest(archive)
    assert result["metadata"]["labels"] == {
        "org.opencontainers.image.revision": "919caec",
        "org.opencontainers.image.version": "git-919caec2b692",
        "worker-mcp.ledger-downgrade": "3-to-2",
    }
    with pytest.raises(ops.Rejected):
        resources.image_export("openclaw", {"builds": {}, "services": {}})


def test_export_image_is_a_read_action_for_managed_services(system, monkeypatch):
    monkeypatch.setattr(cli.resources, "image_export", lambda service, status: {"service": service})
    assert control.run("export-image", ops.encode({"service": "worker-mcp"})) == {"service": "worker-mcp"}
    with pytest.raises(ops.Rejected):
        control.run("export-image", ops.encode({"service": "openclaw"}))
    assert control.decode_request("read", ops.encode({"action": "export-image", "service": "worker-mcp"}))


def test_private_profiles_and_reuse(system):
    profile = {"environment": {"WORKER_MCP_MAX_OUTPUT_TOKENS": 16384,
                               "WORKER_MCP_DEADLINE_SECONDS": 240}}
    control.run("save-profile", packet("save-profile", payload=profile))
    result = control.run("profiles", ops.encode({"service": "ck-mcp"}))
    assert result == {ops.digest(ops.encode(profile)): profile}
    assert control.run("profiles", ops.encode({"service": "openclaw"})) == {}


def test_model_mismatch_prevents_outage(system, monkeypatch):
    monkeypatch.setattr(cli.resources, "model_probe", lambda env: "missing")
    monkeypatch.setattr(ops, "docker", lambda *args, **kw: '{"services":{"worker-mcp":{}}}')
    profile = {"environment": {"WORKER_DEFAULT_TIMEOUT_MS": 60000,
                               "WORKER_MAX_TIMEOUT_MS": 210000}}
    with pytest.raises(ops.Rejected, match="model unavailable"):
        control.run("configure", packet("configure", "worker-mcp", profile))
    assert not control.read_status()[0]["pending"]


def test_log_diagnostics_redact_unknown_fields():
    result = cli.resources.log_summary(b"ERROR token=private expired\npermission denied /home/user")
    assert result["terms"]["denied"] == 1
    assert "private" not in str(result) and "/home" not in str(result)


def test_restore_into_isolated_location(system, monkeypatch):
    folder = ops.DATA / ("a" * 64)
    folder.mkdir()
    path = folder / "data-0.tar"
    with tarfile.open(path, "w") as archive:
        entry = tarfile.TarInfo("example/file")
        entry.size = 3
        archive.addfile(entry, io.BytesIO(b"abc"))
    digest = lambda p: ops.digest(p.read_bytes())
    monkeypatch.setattr(sys.modules["backup"], "digest", digest, raising=False)
    (folder / "verified.json").write_bytes(ops.encode({
        "services": ["openclaw"], "archives": {path.name: digest(path)}}))
    raw = packet("restore", "openclaw", folder.name)
    op = control.run("restore", raw)["operation"]
    assert (ops.DATA / ("restore-" + op) / "data-0/example/file").read_bytes() == b"abc"
    path.write_bytes(b"damage")
    with pytest.raises(ops.Rejected, match="digest mismatch"):
        control.run("restore", packet("restore", "openclaw", folder.name))


def test_crlf_worker_build_rejected(system):
    encoded = base64.b64encode(b"package main\r\n").decode()
    data = {"revision": "b" * 40, "files": {"cmd/worker-mcp/main.go": encoded,
                                            "go.mod": "", "go.sum": ""}}
    with pytest.raises(ops.Rejected, match="CRLF"):
        control.run("build", packet("build", "worker-mcp", data))


def _source_git(monkeypatch, dockerfile, server=b"print('ok')\n"):
    revision = "a" * 40
    entries = (b"100644 blob " + b"1" * 40 + b"\tserver.py\0" +
               b"100644 blob " + b"2" * 40 + b"\trequirements.txt\0")
    def fake_git(repo, *args):
        if args[0] == "rev-parse":
            return revision.encode()
        if args[0] == "show":
            return dockerfile
        if args[0] == "ls-tree":
            return entries
        if args[0] == "cat-file":
            return server if args[2] == "1" * 40 else b"-r\n"
        raise AssertionError(args)
    monkeypatch.setattr(cli, "git", fake_git)
    return revision


def test_current_and_archived_recipes_are_separate(monkeypatch):
    revision = _source_git(monkeypatch, b"old recipe")
    monkeypatch.setitem(cli.RECIPES, "ck-mcp", ops.digest(b"new recipe"))
    monkeypatch.setitem(cli.ARCHIVED_RECIPES, "ck-mcp", ops.digest(b"old recipe"))
    with pytest.raises(ops.Rejected, match="Dockerfile changed"):
        cli.source({}, "ck-mcp", revision)
    assert cli.source({}, "ck-mcp", revision, cli.ARCHIVED_RECIPES)["revision"] == revision


def test_ck_crlf_source_is_rejected(monkeypatch):
    revision = _source_git(monkeypatch, b"new recipe", b"print('ok')\r\n")
    monkeypatch.setitem(cli.RECIPES, "ck-mcp", ops.digest(b"new recipe"))
    with pytest.raises(ops.Rejected, match="CRLF"):
        cli.source({}, "ck-mcp", revision)


def test_ck_dockerfile_pins_revision_labels():
    text = (ROOT.parent / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG SOURCE_SHA=unknown" in text
    assert 'org.opencontainers.image.revision="${SOURCE_SHA}"' in text
    assert 'org.opencontainers.image.version="${VERSION}"' in text


def test_candidate_passes_revision_to_both_application_images(monkeypatch):
    calls = []
    def fake_docker(*args, timeout=30, data=b""):
        calls.append(args)
        if args[0] == "image":
            return json.dumps([{"Id": "sha256:" + "1" * 64, "Config": {}}])
        return "built"
    monkeypatch.setattr(ops, "docker", fake_docker)
    for service in ("ck-mcp", "worker-mcp"):
        calls.clear()
        revision = "a" * 40
        image = ops.candidate(service, {"revision": revision, "files": {}}, b"context")
        assert image == "sha256:" + "1" * 64
        build = next(call for call in calls if call[0] == "build")
        assert "SOURCE_SHA=" + revision in build
        assert "VERSION=git-" + revision[:12] in build


def test_update_manifest_binds_old_and_new_artifacts(monkeypatch):
    names = ("control.py", "operations.py", "resources.py", "backup.py", "release.py",
             "ck-mcp.Dockerfile", "worker-mcp.Dockerfile", "openportfolio.Dockerfile")
    files = {name: name.encode() for name in names}
    old = {name: "0" * 64 for name in names}
    new = {name: ops.digest(value) for name, value in files.items()}
    monkeypatch.setattr(cli, "release_files", lambda settings: files)
    monkeypatch.setattr(cli, "INSTALLED_ARTIFACTS", old)
    monkeypatch.setattr(cli, "bundle", lambda settings: b"installer")
    monkeypatch.setattr(cli, "invoke", lambda settings, action: {
        "generation": 2, "installation": "i", "platform": "p", "integrity": True,
        "qualified": True, "pending": None, "artifacts": {}})
    data = cli.update_bundle({})
    manifest = cli.update_manifest({}, data)
    assert b"\nupdate(" in data
    assert manifest["update"] == ops.digest(data)
    assert manifest["old"] == old and manifest["new"] == new
    assert manifest["old_matches_installed"] is False
    # The real function reads launchers that exist only on the operator's computer.
    monkeypatch.setattr(cli, "expected_artifacts", lambda settings: new)
    monkeypatch.setattr(cli, "invoke", lambda settings, action: {"artifacts": dict(old)})
    assert cli.update_manifest({}, data)["old_matches_installed"] is True
    assert manifest["warnings"]


def test_staged_update_decodes_the_bound_json_before_calling_update(monkeypatch):
    files = {name: name.encode() for name in cli.INSTALLED_ARTIFACTS}
    monkeypatch.setattr(cli, "release_files", lambda settings: files)
    binding = {"generation": 22, "installation": "i", "platform": "p", "pending": None,
               "containers": {"openclaw": "current"}}
    data = cli.update_bundle({}, binding)
    compile(data, "<nas-ops>", "exec")
    # Execute the generated entry point, but replace the privileged function with a recorder.
    module = ast.parse(data, feature_version=(3, 8))
    invocation = ast.Module(body=module.body[-1:], type_ignores=[])
    calls = []
    exec(compile(invocation, "<nas-ops>", "exec"), {"json": json, "update": calls.append})
    assert len(calls) == 1
    assert calls[0]["binding"] == binding
    assert calls[0]["old"] == cli.INSTALLED_ARTIFACTS
    assert {name: base64.b64decode(value) for name, value in calls[0]["files"].items()} == files


def test_cli_refuses_recipe_writes_until_admin_update(monkeypatch):
    monkeypatch.setattr(cli, "config", lambda: {})
    monkeypatch.setattr(cli, "invoke", lambda settings, action: {
        "services": {"ck-mcp": {}}, "artifacts": {}})
    monkeypatch.setattr(cli, "artifact_warnings", lambda settings, status: ["outdated"])
    monkeypatch.setattr(sys, "argv", ["cli", "apply", "rollback", "ck-mcp", "--approved", "x"])
    with pytest.raises(ops.Rejected, match="outdated"):
        cli.main()


@pytest.mark.parametrize("action", ["start", "stop", "restart"])
def test_lifecycle_pinned_to_service(system, monkeypatch, action):
    calls = []
    monkeypatch.setattr(ops, "docker", lambda *args, **kw: calls.append(args))
    control.run(action, packet(action, "openclaw"))
    assert calls == [(action, "openclaw-gateway")]


def test_enroll_portfolio_only_matching_compose_service(system, monkeypatch):
    ident = "a" * 64
    item = container(ident)
    item["Name"] = "/openportfolio-openportfolio-1"
    item["HostConfig"].update(CapDrop=["ALL"], ReadonlyRootfs=True, Memory=256 * 1024 * 1024)
    item["Config"]["Env"] = ["OPENPORTFOLIO_ENV=production", "OPENPORTFOLIO_TRUSTED_PROXIES=172.18.0.1/32"]
    item["Config"]["Labels"] = {"com.docker.compose.project": "openportfolio",
                                "com.docker.compose.service": "other"}
    system[ident] = system[item["Name"][1:]] = item
    monkeypatch.setattr(ops, "SERVICES", ops.SERVICES.copy())
    with pytest.raises(ops.Rejected):
        control.run("enroll", packet("enroll", "openportfolio", ident))
    item["Config"]["Labels"]["com.docker.compose.service"] = "openportfolio"
    control.run("enroll", packet("enroll", "openportfolio", ident))
    assert control.read_status()[0]["services"]["openportfolio"]["managed"]


def test_missing_shared_network_repair_only_by_pinned_id(system, monkeypatch):
    item = system["worker-mcp"]
    networks = item["NetworkSettings"]["Networks"]
    networks["ck-worker-internal"]["NetworkID"] = "pinned"
    (ops.BASE / "baseline.json").write_bytes(ops.encode(control.baseline()))
    networks.pop("ck-worker-internal")
    def docker(*args):
        if args[1] == "inspect":
            return "pinned"
        assert args == ("network", "connect", "--alias", "worker-mcp", "pinned", "worker-mcp")
        networks["ck-worker-internal"] = {"NetworkID": "pinned"}
    monkeypatch.setattr(ops, "docker", docker)
    control.run("reconnect", packet("reconnect", "worker-mcp"))
    assert "ck-worker-internal" in networks


@pytest.mark.parametrize("role,action", [("read", "deploy"), ("write", "status"),
                                         ("read", "exec"), ("write", "shell")])
def test_role_boundary(role, action):
    with pytest.raises(ops.Rejected):
        control.decode_request(role, ops.encode({"action": action}))


def test_actual_cli_packet_round_trip(system, monkeypatch, tmp_path):
    for name in cli.LAUNCHERS:
        (tmp_path / name).write_bytes(b"synthetic launcher")
        monkeypatch.setitem(cli.LAUNCHERS, name, ops.digest(b"synthetic launcher"))
    settings = dict(SSH_KEY="existing", NAS_HOST="example", ADMIN_USER="operator",
                    KNOWN_HOSTS="pinned", NAS_PORT="22", LAUNCHERS=str(tmp_path))
    monkeypatch.setattr(cli, "config", lambda: settings)
    actions = []
    def run(argv, **kwargs):
        role = argv[-1].split("/")[-1]
        action, raw = control.decode_request(role, kwargs["input"])
        actions.append(action)
        return subprocess.CompletedProcess(argv, 0, stdout=ops.encode(control.run(action, raw)))
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(ops, "backup", lambda *args: None)
    monkeypatch.setattr(sys, "argv", ["cli", "plan", "backup", "ck-mcp"])
    plan = cli.main()
    assert plan["maintenance"] == ["ck-mcp", "worker-mcp"]
    monkeypatch.setattr(sys, "argv", ["cli", "apply", "backup", "ck-mcp", "--approved", plan["plan"]])
    assert cli.main()["operation"] == plan["plan"].split(".")[0]
    with pytest.raises(ops.Rejected, match="plan changed"):
        cli.main()
    assert actions == ["status", "status", "backup", "status"]


def test_dsm_network_id_and_own_shareable_ipc():
    item = container()
    item["NetworkSettings"]["Networks"]["primary"]["NetworkID"] = "a" * 64
    item["HostConfig"].update(NetworkMode="a" * 64, IpcMode="shareable")
    assert ops.recipe("ck-mcp", item)["HostConfig"]["NetworkMode"] == "primary"


@pytest.mark.parametrize("changes", [{"IpcMode": "host"}, {"IpcMode": "container:other"},
                                     {"NetworkMode": "host"}, {"SecurityOpt": []}])
def test_diagnose_incompatible_service_without_authorizing_mutations(system, changes):
    system["synology-mcp"]["HostConfig"].update(changes)
    assert control.run("status", b"")["services"]["ck-mcp"]["restriction"]
    with pytest.raises(ops.Rejected):
        control.run("restart", packet("restart"))
