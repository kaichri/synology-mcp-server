"""One approval covers builds, backups, cutovers, acceptance and the way back."""
import copy
import json
import subprocess
import sys

import pytest

from nas_engine import (NAMES, NEW, OLD, cli, control, container, engine, image, ops, packet, query,  # noqa: F401
                        resources, system, unhealthy)

SERVICES = list(NAMES)
SOURCES = {
    "ck-mcp": ["requirements.txt", "server.py", "search_usage.py", "search_providers.py", "search_router.py",
               "search_merge.py", "openportfolio_client.py"],
    "worker-mcp": ["go.mod", "go.sum", "cmd/worker-mcp/main.go"],
    "openportfolio": ["go.mod", "go.sum", "web/embed.go", "frontend/package.json"],
}
FAILED = subprocess.CalledProcessError(1, ["docker", "build"])


def built(service):
    value = image(3) if service == "openclaw" else {
        "revision": "a" * 40, "files": {name: "eA==" for name in SOURCES[service]}}
    return {"service": service, "source": {"build": value}, "profile": None,
            "rollback": resources.POLICY[service]["rollback"]}


def configured(service, **profile):
    return {"service": service, "source": "current", "profile": profile or {"cpu_shares": 512},
            "rollback": "automatic"}


def release(*units):
    return packet("release", "*", {"units": list(units)})


def verbs(engine):
    return [call[0] for call in engine.calls if call[0] in ("build", "backup", "create")]


def probe(engine):
    for item in engine.items.values():
        item["State"]["Health"].setdefault("Log", []).append({"ExitCode": 0})


@pytest.mark.parametrize("service", SERVICES)
def test_one_approval_updates_any_managed_service(engine, service):
    before = engine.running()
    raw = release(built(service))
    probe(engine)
    result = control.run("release", raw)
    assert result["status"] == "completed" and verbs(engine) == ["build", "backup", "create"]
    row = engine.status()
    assert row["pending"] is None and row["services"][service]["managed"]
    assert row["services"][service]["current"]["image"] == NEW
    assert result["units"][0]["backup"] == control.backup_id(result["operation"], service)
    assert any(entry["id"] == result["units"][0]["backup"] for entry in resources.backups(service))
    others = {key: value for key, value in engine.running().items() if key != service}
    assert others == {key: value for key, value in before.items() if key != service}


def test_image_and_configuration_change_in_a_single_cutover(engine):
    unit = dict(built("ck-mcp"), profile={"environment": {"WORKER_MCP_DEADLINE_SECONDS": 240}, "cpu_shares": 512})
    assert control.run("release", release(unit))["status"] == "completed"
    assert verbs(engine).count("create") == 1
    current = engine.items["synology-mcp"]
    assert current["Image"] == NEW and "WORKER_MCP_DEADLINE_SECONDS=240" in current["Config"]["Env"]
    assert current["HostConfig"]["CpuShares"] == 512


def test_all_services_in_one_approval(engine):
    result = control.run("release", release(*map(built, SERVICES)))
    assert [unit["status"] for unit in result["units"]] == ["done"] * 4
    # Every image exists before the first service is interrupted.
    assert verbs(engine) == ["build"] * 4 + ["backup", "create"] * 4
    assert set(engine.running().values()) == {(engine.items[name]["Id"], NEW) for name in NAMES.values()}


def test_regular_probes_and_own_transitions_during_the_release_are_not_drift(engine, monkeypatch):
    original = ops.switch

    def switch(*args, **kwargs):
        probe(engine)
        original(*args, **kwargs)
        probe(engine)

    monkeypatch.setattr(ops, "switch", switch)
    assert control.run("release", release(built("worker-mcp"), built("ck-mcp")))["status"] == "completed"


def test_approval_is_used_once(engine):
    raw = release(built("ck-mcp"))
    control.run("release", raw)
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("release", raw)


# ---------------------------------------------------------------- failures

def test_transient_build_failure_is_repeated_inside_the_release(engine):
    engine.builds = [FAILED, NEW]
    assert control.run("release", release(built("ck-mcp")))["status"] == "completed"


def test_failed_build_changes_nothing_and_the_same_approval_can_continue(engine):
    before = engine.running()
    raw = release(built("worker-mcp"), built("ck-mcp"))
    engine.builds = [NEW, FAILED, FAILED, FAILED]
    result = control.run("release", raw)
    assert result["status"] == "not-applied" and result["reason"] == "docker-build-failed"
    assert engine.running() == before and "backup" not in verbs(engine)
    assert engine.status()["pending"] is None
    assert control.run("release", raw)["status"] == "completed"


def test_changed_input_or_state_after_a_failed_build_needs_a_new_approval(engine):
    raw = release(built("ck-mcp"))
    engine.builds = [FAILED] * 3
    control.run("release", raw)
    changed = json.loads(raw)
    changed["payload"]["units"][0]["source"]["build"]["files"]["server.py"] = "eQ=="
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("release", ops.encode(changed))
    control.run("restart", packet("restart", "worker-mcp"))
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("release", raw)


@pytest.mark.parametrize("service", SERVICES)
def test_failed_backup_leaves_everything_running(engine, service):
    before = engine.running()
    engine.fail["backup"] = [OSError("disk full")]
    result = control.run("release", release(built(service)))
    assert result["status"] == "not-applied" and result["units"][0]["status"] == "unchanged"
    assert engine.running() == before and engine.status()["pending"] is None


@pytest.mark.parametrize("service", SERVICES)
@pytest.mark.parametrize("verb", ["rename", "create", "start"])
def test_failed_cutover_step_returns_without_another_approval(engine, monkeypatch, service, verb):
    before = engine.running()
    if verb == "create":
        monkeypatch.setattr(ops, "engine_create", lambda name, body: ops.require(False, "container create failed"))
    else:
        engine.fail[verb] = [subprocess.CalledProcessError(1, ["docker", verb])]
    result = control.run("release", release(built(service)))
    assert result["status"] == ("unchanged" if verb == "rename" else "rolled-back")
    assert engine.running() == before
    status = engine.status()
    assert status["pending"] is None and all(row["managed"] for row in status["services"].values())


def test_completed_services_stay_when_a_later_one_returns(engine):
    engine.on_start["synology-mcp"] = unhealthy
    before = engine.running()
    result = control.run("release", release(built("worker-mcp"), built("ck-mcp"), built("openportfolio")))
    assert result["status"] == "rolled-back"
    assert [unit["status"] for unit in result["units"]] == ["done", "rolled-back"]
    after = engine.running()
    assert after["worker-mcp"][1] == NEW
    assert after["ck-mcp"] == before["ck-mcp"] and after["openportfolio"] == before["openportfolio"]


def test_incompatible_migration_is_held_and_repaired_by_a_new_release(engine):
    def start(item):
        query(engine.database("openportfolio"), "INSERT INTO schema_version VALUES (2)")
        unhealthy(item)
    name = NAMES["openportfolio"]
    engine.on_start[name] = start
    result = control.run("release", release(built("openportfolio")))
    assert result["status"] == "held" and "openportfolio" not in engine.running()
    assert result["units"][0]["backup"] == engine.status()["services"]["openportfolio"]["rollback"]["backup"]
    engine.on_start.clear()
    engine.builds = [image(4)]
    assert control.run("release", release(built("openportfolio")))["status"] == "completed"
    row = engine.status()["services"]["openportfolio"]
    assert row["attention"] is None and row["current"]["image"] == image(4)


def test_incompatible_migration_returns_with_the_backup_named_in_the_plan(engine):
    before = engine.running()
    engine.on_start[NAMES["openportfolio"]] = lambda item: (
        query(engine.database("openportfolio"), "DROP TABLE rows"), unhealthy(item))
    raw = release(built("openportfolio"))
    planned = control.backup_id(json.loads(raw)["approval"], "openportfolio")
    assert control.run("release", raw)["status"] == "held"
    control.run("rollback", packet("rollback", "openportfolio", planned))
    assert engine.running() == before
    assert query(engine.database("openportfolio"), "SELECT value FROM rows") == [("original",)]


def test_held_openclaw_image_keeps_the_explicit_rollback(engine):
    before = engine.running()
    engine.on_start[NAMES["openclaw"]] = unhealthy
    assert control.run("release", release(built("openclaw")))["status"] == "held"
    engine.on_start.clear()
    control.run("rollback", packet("rollback", "openclaw"))
    assert engine.running() == before


def test_unhealthy_service_can_be_repaired_but_an_unhealthy_neighbor_blocks(engine):
    unhealthy(engine.items["worker-mcp"])
    with pytest.raises(ops.Rejected, match="service is not healthy: worker-mcp"):
        control.run("release", release(built("ck-mcp")))
    assert engine.status()["pending"] is None
    assert control.run("release", release(built("worker-mcp")))["status"] == "completed"
    assert engine.status()["services"]["worker-mcp"]["current"]["health"] == "healthy"


# ---------------------------------------------------------------- drift

def foreign_container(engine, name):
    engine.items[name]["Id"] = "f" * 64


def foreign_mount(engine, name):
    engine.items[name]["Mounts"].append({"Type": "volume", "Name": "x", "Destination": "/x", "RW": True,
                                         "Source": str(engine.root / "volumes" / "x" / "_data")})
    engine.items[name]["HostConfig"]["Mounts"].append({"Type": "volume", "Source": "x", "Target": "/x"})


def foreign_network(engine, name):
    engine.items[name]["NetworkSettings"]["Networks"]["foreign"] = {"NetworkID": "x"}


def foreign_stop(engine, name):
    engine.items[name]["State"]["Running"] = False


CHANGES = [(foreign_container, "container"), (foreign_mount, "mounts"), (foreign_network, "network"),
           (foreign_stop, "state")]


@pytest.mark.parametrize("change, label", CHANGES)
@pytest.mark.parametrize("victim", ["synology-mcp", "worker-mcp"])
@pytest.mark.parametrize("moment", ["build", "backup"])
def test_external_drift_during_the_release_stops_before_the_cutover(engine, monkeypatch, change, label, victim, moment):
    original = getattr(ops, "candidate" if moment == "build" else "backup")

    def disturbed(*args):
        result = original(*args)
        change(engine, victim)
        return result

    monkeypatch.setattr(ops, "candidate" if moment == "build" else "backup", disturbed)
    result = control.run("release", release(built("ck-mcp")))
    service = "ck-mcp" if victim == "synology-mcp" else victim
    assert result["status"] == "operator-required" and "create" not in verbs(engine)
    assert label in result["reason"] and service in result["reason"]
    # Nothing was replaced: only an interrupted service leaves an operation to recover.
    assert bool(engine.state()["pending"]) is (change is foreign_stop)


def test_replaced_secret_stops_the_cutover_and_returns(engine, monkeypatch, tmp_path):
    secret = tmp_path / "secrets" / "worker_precheck_token"
    secret.write_text("synthetic-precheck-token")
    secret.chmod(0o600)
    engine_owner = (tmp_path / "secrets" / "worker_mcp_token")
    engine_owner.chmod(0o600)
    unit = configured("ck-mcp", environment={resources.PRECHECK_ENV: resources.PRECHECK_TARGET})
    original = ops.backup

    def backup(*args):
        original(*args)
        replacement = tmp_path / "secrets" / "other"
        replacement.write_text("synthetic-foreign-tokens")
        replacement.chmod(0o600)
        replacement.replace(secret)

    monkeypatch.setattr(ops, "backup", backup)
    before = engine.running()
    result = control.run("release", release(unit))
    assert result["status"] == "unchanged" and result["reason"] == "precheck token file changed"
    assert engine.running() == before


def test_changed_administration_stops_the_release(engine, monkeypatch):
    original = ops.candidate

    def candidate(*args):
        (ops.BASE / "release.py").write_text("foreign")
        return original(*args)

    monkeypatch.setattr(ops, "candidate", candidate)
    result = control.run("release", release(built("ck-mcp")))
    assert result["status"] == "operator-required" and "administration changed" in result["reason"]
    assert "backup" not in verbs(engine)


# ---------------------------------------------------------------- boundaries

@pytest.mark.parametrize("change", [
    {"command": "sh"}, {"rollback": "always"}, {"source": {"image": "latest"}}, {"source": {"path": "/x"}},
    {"service": "nas-app-x"}, {"service": "unknown"}, {"source": "current"},
    {"profile": {"volumes": ["/:/host"]}}, {"profile": {"claude_model_policy": True}},
])
def test_release_accepts_no_free_form_input(engine, change):
    with pytest.raises(ops.Rejected):
        control.run("release", release(dict(built("ck-mcp"), **change)))
    assert engine.calls == [] and engine.state()["generation"] == 0


def test_duplicate_or_empty_units_are_rejected(engine):
    for units in ([], [built("ck-mcp"), built("ck-mcp")]):
        with pytest.raises(ops.Rejected):
            control.run("release", packet("release", "*", {"units": units}))


@pytest.mark.parametrize("service", ["ck-mcp", "openportfolio", "openclaw"])
def test_a_plan_cannot_weaken_the_rollback_policy(engine, service):
    with pytest.raises(ops.Rejected, match="rollback strategy"):
        control.run("release", release(dict(built(service), rollback="automatic")))


def test_only_an_image_prepared_here_is_accepted(engine):
    unit = {"service": "ck-mcp", "source": {"image": NEW}, "profile": None, "rollback": "schema"}
    with pytest.raises(ops.Rejected, match="not prepared here"):
        control.run("release", release(unit))
    state = engine.state()
    state["builds"] = {"ck-mcp": NEW}
    control.save(state)
    assert control.run("release", release(unit))["status"] == "completed"


def test_a_future_service_needs_one_policy_entry(engine, monkeypatch):
    item = copy.deepcopy(engine.items["worker-mcp"])
    item.update(Id="7" * 64, Name="/future")
    folder = engine.root / "volumes" / "future" / "_data"
    folder.mkdir(parents=True)
    query(folder / "future.sqlite", "CREATE TABLE rows(value TEXT)")
    item["Mounts"][0].update(Name="future", Source=str(folder))
    item["HostConfig"]["Mounts"][0]["Source"] = "future"
    engine.items["future"] = item
    monkeypatch.setitem(resources.POLICY, "future", {"group": ("future",), "rollback": "schema"})
    monkeypatch.setitem(ops.SERVICES, "future", "future")
    state = engine.state()
    state["current"]["future"] = item["Id"]
    state["mounts"] = {"future": ops.mount_identity(item)}
    state["builds"] = {"future": NEW}
    control.save(state)
    unit = {"service": "future", "source": {"image": NEW}, "profile": None, "rollback": "schema"}
    engine.on_start["future"] = lambda value: (
        query(folder / "future.sqlite", "ALTER TABLE rows ADD COLUMN x TEXT"), unhealthy(value))
    assert control.run("release", release(unit))["status"] == "held"


# ---------------------------------------------------------------- command line

@pytest.fixture
def line(engine, tmp_path, monkeypatch):
    calls = []

    def invoke(settings, action, raw=b""):
        calls.append(action)
        return control.run(action, raw)

    def run(command, manifest, *extra):
        path = tmp_path / "release.json"
        path.write_text(json.dumps(manifest))
        monkeypatch.setattr(sys, "argv", ["cli", command, "release", "--target", str(path), *extra])
        return cli.main()

    monkeypatch.setattr(cli, "config", lambda: {})
    monkeypatch.setattr(cli, "artifact_warnings", lambda settings, status: [])
    monkeypatch.setattr(cli, "source", lambda settings, service, revision: dict(
        built(service)["source"]["build"], revision=revision))
    monkeypatch.setattr(cli, "invoke", invoke)
    monkeypatch.setattr(cli.time, "sleep", lambda seconds: None)
    run.calls = calls
    return run


MANIFEST = {"units": [{"service": "openportfolio", "revision": "b" * 40},
                      {"service": "ck-mcp", "revision": "a" * 40, "profile": {"cpu_shares": 512}}]}


def test_two_commands_and_one_approval(engine, line):
    plan = line("plan", MANIFEST)
    probe(engine)
    result = line("apply", MANIFEST, "--approved", plan["plan"])
    assert result["status"] == "completed"
    assert line.calls == ["status", "status", "release"]


def test_plan_states_the_way_back_before_the_approval(engine, line):
    plan = line("plan", MANIFEST)
    portfolio, ck = plan["units"]
    assert portfolio["rollback"]["strategy"] == "schema"
    backup = control.backup_id(plan["plan"].split(".")[0], "openportfolio")
    assert portfolio["rollback"]["verified_backup"] == backup
    assert "nas plan rollback openportfolio --target " + backup in portfolio["rollback"]["if_not_returned"]
    assert ck["interrupts"] == ["ck-mcp", "worker-mcp"] and portfolio["interrupts"] == ["openportfolio"]
    assert "eA==" not in json.dumps(plan)


def test_changed_manifest_is_refused_locally(line):
    plan = line("plan", MANIFEST)
    changed = copy.deepcopy(MANIFEST)
    changed["units"][1]["profile"]["cpu_shares"] = 1024
    with pytest.raises(ops.Rejected, match="plan changed"):
        line("apply", changed, "--approved", plan["plan"])
    assert "release" not in line.calls


def test_lost_connection_only_reads_and_never_resends(engine, line, monkeypatch):
    plan = line("plan", MANIFEST)
    direct = cli.invoke
    sent = []

    def invoke(settings, action, raw=b""):
        result = direct(settings, action, raw)
        if action == "release":
            sent.append(raw)
            raise cli.ConnectionLost("lost")
        return result

    monkeypatch.setattr(cli, "invoke", invoke)
    assert line("apply", MANIFEST, "--approved", plan["plan"])["status"] == "completed"
    assert len(sent) == 1


def test_lost_request_reports_an_unused_approval(engine, line, monkeypatch):
    plan = line("plan", MANIFEST)
    direct = cli.invoke

    def invoke(settings, action, raw=b""):
        if action == "release":
            raise cli.ConnectionLost("lost")
        return direct(settings, action, raw)

    monkeypatch.setattr(cli, "invoke", invoke)
    with pytest.raises(ops.Rejected, match="still unused"):
        line("apply", MANIFEST, "--approved", plan["plan"])


def test_running_release_is_visible_in_the_status(engine, monkeypatch):
    seen = []
    original = ops.backup

    def backup(*args):
        seen.append(control.read_status()[0]["pending"]["step"])
        original(*args)

    monkeypatch.setattr(ops, "backup", backup)
    control.run("release", release(built("ck-mcp")))
    assert seen == ["backup"]


@pytest.mark.parametrize("service", ["ck-mcp", "openportfolio"])
def test_acceptance_that_already_fails_blocks_before_any_change(engine, monkeypatch, service):
    """An unreachable probe would otherwise turn every cutover into a failed one."""
    if service == "ck-mcp":
        engine.oauth = [None, None, None]
    else:
        monkeypatch.setattr(resources, "portfolio_request", lambda *args: None)
    before = engine.running()
    with pytest.raises(ops.Rejected, match="acceptance failed"):
        control.run("release", release(built(service)))
    assert engine.running() == before and verbs(engine) == []
    assert engine.status()["pending"] is None and engine.state()["generation"] == 0


@pytest.mark.parametrize("change, label", CHANGES[:3])
def test_change_during_the_preflight_is_not_taken_as_the_approved_state(engine, monkeypatch, change, label):
    original = resources.accept

    def accept(service, item):
        original(service, item)
        change(engine, NAMES["ck-mcp"])

    monkeypatch.setattr(resources, "accept", accept)
    with pytest.raises(ops.Rejected, match="ck-mcp .*" + label):
        control.run("release", release(built("ck-mcp")))
    assert verbs(engine) == [] and engine.state()["generation"] == 0


@pytest.mark.parametrize("change, label", CHANGES[:3])
def test_single_deploy_refuses_a_change_during_its_build(engine, monkeypatch, change, label):
    original = ops.candidate

    def candidate(*args):
        result = original(*args)
        change(engine, NAMES["ck-mcp"])
        return result

    monkeypatch.setattr(ops, "candidate", candidate)
    with pytest.raises(ops.Rejected, match="ck-mcp .*" + label):
        control.run("deploy", packet("deploy", "ck-mcp", built("ck-mcp")["source"]["build"]))
    assert "create" not in verbs(engine)


# ---------------------------------------------------------------- reviewed external changes

@pytest.mark.parametrize("change", [foreign_container, foreign_mount])
def test_intended_external_change_is_accepted_after_review(engine, change):
    change(engine, NAMES["worker-mcp"])
    with pytest.raises(ops.Rejected, match="nas plan accept worker-mcp"):
        control.run("release", release(built("worker-mcp")))
    control.run("accept", packet("accept", "worker-mcp"))
    assert control.run("release", release(built("worker-mcp")))["status"] == "completed"


def test_accepted_network_of_an_enrolled_service(engine):
    foreign_network(engine, NAMES["openportfolio"])
    control.run("accept", packet("accept", "openportfolio"))
    assert engine.status()["services"]["openportfolio"]["network_match"] is True


def test_accept_is_bound_to_the_reviewed_change(engine):
    foreign_mount(engine, NAMES["worker-mcp"])
    raw = packet("accept", "worker-mcp")
    foreign_container(engine, NAMES["worker-mcp"])
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("accept", raw)


def test_accept_keeps_the_container_rules(engine):
    foreign_container(engine, NAMES["worker-mcp"])
    engine.items[NAMES["worker-mcp"]]["HostConfig"]["Privileged"] = True
    with pytest.raises(ops.Rejected, match="unsupported host access"):
        control.run("accept", packet("accept", "worker-mcp"))
    engine.items[NAMES["worker-mcp"]]["HostConfig"]["Privileged"] = False
    with pytest.raises(ops.Rejected, match="nothing to accept"):
        control.run("accept", packet("accept", "ck-mcp"))
