"""An approval binds what matters for the operation, not monitoring noise."""
import copy
import json
import subprocess
import sys

import pytest

from test_nas_deployment import cli, container, control, ops, packet, system  # noqa: F401


def probe(item, code=0):
    item["State"]["Health"].setdefault("Log", []).append({"ExitCode": code})


@pytest.fixture
def quiet(monkeypatch):
    calls = []
    monkeypatch.setattr(ops, "docker", lambda *args, **kwargs: calls.append(args) or "")
    return calls


@pytest.mark.parametrize("name", ["synology-mcp", "worker-mcp", "openclaw-gateway"])
@pytest.mark.parametrize("code", [0, 1])
def test_regular_probe_keeps_the_plan_valid(system, quiet, name, code):
    raw = packet("restart")
    for _ in range(3):
        probe(system[name], code)
    system[name]["State"]["Health"]["FailingStreak"] = code
    control.run("restart", raw)
    assert quiet == [("restart", "synology-mcp")]


def test_starting_to_healthy_keeps_the_plan_valid(system, quiet):
    system["synology-mcp"]["State"]["Health"]["Status"] = "starting"
    raw = packet("restart")
    system["synology-mcp"]["State"]["Health"]["Status"] = "healthy"
    control.run("restart", raw)


def test_probe_during_preflight_is_not_drift(system, quiet, monkeypatch):
    original = control.request

    def request(*args):
        result = original(*args)
        probe(system["synology-mcp"])
        return result

    raw = packet("restart")
    monkeypatch.setattr(control, "request", request)
    control.run("restart", raw)


def test_unrelated_service_operation_keeps_the_plan_valid(system, quiet):
    raw = packet("restart", "ck-mcp")
    control.run("restart", packet("restart", "openclaw"))
    control.run("restart", raw)
    assert quiet == [("restart", "openclaw-gateway"), ("restart", "synology-mcp")]


def test_unrelated_enrollment_candidate_keeps_the_plan_valid(system, quiet, monkeypatch):
    raw = packet("restart")
    monkeypatch.setattr(control.resources, "discover",
                        lambda include_network=False: [{"service": "nas-app-x", "id": "a" * 64}])
    control.run("restart", raw)


def drift_container(item):
    item["Id"] = "foreign"


def drift_mount(item):
    item["Mounts"][0]["Source"] = "/foreign"


def drift_network(item):
    item["NetworkSettings"]["Networks"]["foreign"] = {}


def drift_unhealthy(item):
    item["State"]["Health"]["Status"] = "unhealthy"


def drift_image(item):
    item["Image"] = "sha256:" + "9" * 64


@pytest.mark.parametrize("name", ["synology-mcp", "worker-mcp"])
@pytest.mark.parametrize("change", [drift_container, drift_mount, drift_network, drift_unhealthy, drift_image])
def test_real_drift_in_the_group_still_invalidates(system, name, change):
    raw = packet("backup")
    change(system[name])
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("backup", raw)
    assert control.read_status()[1]["generation"] == 0


def test_group_operation_consumes_the_approval_of_its_members(system, quiet, monkeypatch):
    monkeypatch.setattr(ops, "backup", lambda *args: None)
    raw = packet("restart", "worker-mcp")
    control.run("backup", packet("backup", "ck-mcp"))
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("restart", raw)


def test_approval_cannot_be_replayed_after_returning_to_the_same_containers(system, quiet):
    raw = packet("restart")
    control.run("restart", raw)
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("restart", raw)


@pytest.mark.parametrize("offset", [-1, control.APPROVAL_TTL + 3600] if hasattr(control, "APPROVAL_TTL") else [0])
def test_approval_expires(system, quiet, offset):
    status, _ = control.read_status()
    expires = status["time"] + offset
    raw = ops.encode(dict(service="ck-mcp", payload=None, expires=expires,
                          approval=control.approval(status, "restart", "ck-mcp", None, expires)))
    with pytest.raises(ops.Rejected, match="expired"):
        control.run("restart", raw)
    assert quiet == []


def test_expiry_is_part_of_the_approved_digest(system, quiet):
    data = json.loads(packet("restart"))
    data["expires"] -= 1
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("restart", ops.encode(data))


def test_promote_binds_the_prepared_image(system):
    state = control.read_status()[1]
    state["builds"] = {"openclaw": "sha256:" + "2" * 64}
    control.save(state)
    raw = packet("promote", "openclaw")
    state["builds"] = {"openclaw": "sha256:" + "3" * 64}
    control.save(state)
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("promote", raw)


def test_drift_message_names_service_and_property(system):
    system["worker-mcp"]["Mounts"][0]["Source"] = "/foreign"
    with pytest.raises(ops.Rejected, match=r"worker-mcp \(mounts\)"):
        control.run("backup", packet("backup", "ck-mcp"))


@pytest.fixture
def build(system, monkeypatch):
    monkeypatch.setattr(control.time, "sleep", lambda seconds: None)
    outcomes, seen = [], []

    def candidate(service, payload, context):
        seen.append((service, copy.deepcopy(payload), context))
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(ops, "candidate", candidate)
    return outcomes, seen


FAILED = subprocess.CalledProcessError(1, ["docker", "pull"])
DIGEST = "sha256:" + "2" * 64


def test_transient_build_failure_is_retried_with_identical_inputs(build):
    outcomes, seen = build
    outcomes += [FAILED, subprocess.TimeoutExpired("docker", 1), DIGEST]
    control.run("build", packet("build", "openclaw", "sha256:" + "3" * 64))
    assert control.read_status()[0]["builds"] == {"openclaw": DIGEST}
    assert len(seen) == 3 and seen[0] == seen[1] == seen[2]


def test_failed_build_needs_no_recovery_and_keeps_its_approval(build):
    outcomes, seen = build
    raw = packet("build", "openclaw", "sha256:" + "3" * 64)
    outcomes += [FAILED] * 3
    with pytest.raises(subprocess.CalledProcessError):
        control.run("build", raw)
    assert control.read_status()[0]["pending"] is None
    outcomes += [DIGEST]
    control.run("build", raw)
    assert control.read_status()[0]["builds"] == {"openclaw": DIGEST}


def test_failed_build_of_a_deploy_leaves_no_pending_operation(build):
    outcomes, seen = build
    outcomes += [FAILED] * 3
    with pytest.raises(subprocess.CalledProcessError):
        control.run("deploy", packet("deploy", "openclaw", "sha256:" + "3" * 64))
    assert control.read_status()[0]["pending"] is None


def test_rejected_build_is_never_retried(build):
    outcomes, seen = build
    outcomes += [ops.Rejected("unsupported candidate volumes or id"), DIGEST]
    with pytest.raises(ops.Rejected):
        control.run("build", packet("build", "openclaw", "sha256:" + "3" * 64))
    assert len(seen) == 1


def test_cli_plan_and_apply_carry_one_token(system, quiet, monkeypatch, capsys):
    monkeypatch.setattr(cli, "config", lambda: {})
    monkeypatch.setattr(cli, "artifact_warnings", lambda settings, status: [])
    monkeypatch.setattr(cli, "invoke", lambda settings, action, raw=b"": control.run(action, raw))
    monkeypatch.setattr(sys, "argv", ["cli", "plan", "restart", "ck-mcp"])
    plan = cli.main()
    probe(system["synology-mcp"])
    monkeypatch.setattr(sys, "argv", ["cli", "apply", "restart", "ck-mcp", "--approved", plan["plan"]])
    result = cli.main()
    assert plan["plan"].startswith(result["operation"])
