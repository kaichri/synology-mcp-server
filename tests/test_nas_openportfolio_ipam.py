"""OpenPortfolio static IPv4/IPAM support for NAS-Admin enrollment and cutover."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from test_nas_deployment import cli, container, control, ops, packet, system  # noqa: F401
from test_nas_openportfolio_m63c import _openportfolio_container

NETWORK = "portfolio_internal"
NETWORK_ID = "d" * 64
STATIC_IP = "10.253.255.2"
OTHER_IP = "10.253.255.3"
PORTFOLIO_ID = "e" * 64
PORTFOLIO_NAME = "/openportfolio-openportfolio-1"
IMAGE_OLD = "sha256:" + "1" * 64
IMAGE_NEW = "sha256:" + "2" * 64


def portfolio(tmp_path, *, ident=PORTFOLIO_ID, ip=STATIC_IP, network_id=NETWORK_ID,
              aliases=("portfolio-alias",), networks=None, port_ip=None):
    item = _openportfolio_container(tmp_path, include_backups=True, include_secrets=True,
                                    port_ip=port_ip)
    item["Id"] = ident
    item["Image"] = IMAGE_OLD
    item["Config"]["Hostname"] = ident[:12]
    item["NetworkSettings"]["Networks"] = networks if networks is not None else {
        NETWORK: {"IPAMConfig": {"IPv4Address": ip}, "NetworkID": network_id,
                  "IPAddress": ip, "Aliases": list(aliases), "Links": None, "DriverOpts": None}
    }
    item["HostConfig"]["NetworkMode"] = NETWORK
    return item


@pytest.fixture
def portfolio_env(system, tmp_path, monkeypatch):
    monkeypatch.setattr(ops, "SERVICES", dict(ops.SERVICES))
    item = portfolio(tmp_path)
    system[PORTFOLIO_NAME.lstrip("/")] = item

    def inspect(name):
        found = system.get(name)
        if found is None:
            found = next((value for value in system.values() if value["Id"] == name), None)
        if found is None:
            raise KeyError(name)
        return copy.deepcopy(found)

    monkeypatch.setattr(ops, "inspect", inspect)
    return system


def set_build(image=IMAGE_NEW):
    state = json.loads((ops.DATA / "state.json").read_bytes())
    state.setdefault("builds", {})["openportfolio"] = image
    control.save(state)


def engine(monkeypatch, items, *, create_error=None, start_error=None, drop_ipam=False,
           override_ipam=None, override_ip=None, network_id=NETWORK_ID):
    """Simulate Docker Engine create/inspect, including Endpoint IPAM assignment."""
    calls = []
    created_ids = set()

    def inspect(name):
        found = items.get(name)
        if found is None:
            found = next((value for value in items.values() if value["Id"] == name), None)
        if found is None:
            raise KeyError(name)
        return copy.deepcopy(found)

    def by_id(identifier):
        for key, value in list(items.items()):
            if value["Id"] == identifier:
                return key, value
        raise KeyError(identifier)

    def docker(*argv, **kwargs):
        calls.append(argv[:2])
        if argv[0] == "compose":
            return json.dumps({"services": {"openportfolio": {}}})
        if argv[0] in ("stop", "start"):
            target = argv[-1]
            for value in items.values():
                if value["Id"] == target:
                    if argv[0] == "start" and target in created_ids:
                        if start_error is not None:
                            raise start_error
                        for info in value["NetworkSettings"]["Networks"].values():
                            info["NetworkID"] = info.get("NetworkID") or network_id
                            if not info.get("IPAddress"):
                                info["IPAddress"] = (
                                    (info.get("IPAMConfig") or {}).get("IPv4Address") or
                                    "10.253.255.99")
                    value["State"]["Running"] = argv[0] == "start"
                    value["State"]["Status"] = "running" if argv[0] == "start" else "exited"
            return ""
        if argv[0] == "rename":
            key, value = by_id(argv[1])
            items.pop(key)
            items[argv[2]] = value
            return ""
        if argv[0] == "network" and len(argv) > 1 and argv[1] == "connect":
            network, identifier = argv[-2], argv[-1]
            _, value = by_id(identifier)
            value["NetworkSettings"]["Networks"].setdefault(
                network, {"IPAMConfig": None, "NetworkID": network, "IPAddress": "",
                          "Aliases": [], "Links": None, "DriverOpts": None})
            return ""
        return ""

    def engine_create(name, body):
        calls.append(("create", name))
        if create_error is not None:
            raise create_error
        previous = items[name + "-nas-previous"]
        created = copy.deepcopy(previous)
        created["Id"] = "f" * 64
        created["Image"] = body["Image"]
        created["Config"] = {key: copy.deepcopy(value) for key, value in body.items()
                             if key not in ("HostConfig", "NetworkingConfig", "Image")}
        created["Config"]["Image"] = body["Image"]
        created["HostConfig"] = copy.deepcopy(body["HostConfig"])
        created["Mounts"] = copy.deepcopy(previous["Mounts"])
        existing_targets = {mount["Destination"] for mount in previous["Mounts"]}
        for mount in body["HostConfig"].get("Mounts") or []:
            if mount.get("Target") not in existing_targets:
                created["Mounts"].append({"Type": mount.get("Type", "bind"),
                                          "Destination": mount["Target"], "Source": mount["Source"],
                                          "RW": not mount.get("ReadOnly", False)})
        primary = body["HostConfig"]["NetworkMode"]
        endpoints = body["NetworkingConfig"]["EndpointsConfig"]
        networks = {}
        for network, endpoint in endpoints.items():
            ipam = copy.deepcopy(endpoint.get("IPAMConfig"))
            if drop_ipam:
                ipam = None
            if override_ipam is not None and network == primary:
                ipam = copy.deepcopy(override_ipam)
            address = (ipam or {}).get("IPv4Address", "")
            if override_ip is not None:
                address = override_ip
            networks[network] = {"IPAMConfig": ipam, "NetworkID": network_id,
                                 "IPAddress": address, "Aliases": list(endpoint.get("Aliases") or []),
                                 "Links": None, "DriverOpts": None}
        # Docker shows no sandbox identity on a created-but-not-started container.
        for info in networks.values():
            info["NetworkID"] = ""
            info["IPAddress"] = ""
        created["NetworkSettings"]["Networks"] = networks
        created["State"]["Running"] = False
        created_ids.add(created["Id"])
        items[name] = created
        return created["Id"]

    def runtime(profile):
        item = items[profile["container"]]
        mounts = [dict(mount, Mode="ro" if not mount["RW"] else "rw") for mount in item["Mounts"]]
        return {"mounts": sorted(mounts, key=lambda mount: mount["Destination"]),
                "ports": copy.deepcopy(item["HostConfig"].get("PortBindings") or {}),
                "networks": sorted(item["NetworkSettings"]["Networks"])}

    release = SimpleNamespace(healthy=lambda *a, **k: None, runtime=runtime,
                              image_id=lambda image: image)
    monkeypatch.setattr(ops, "docker", docker)
    monkeypatch.setattr(ops, "inspect", inspect)
    monkeypatch.setattr(ops, "engine_create", engine_create)
    monkeypatch.setattr(ops, "backup", lambda *args: calls.append(("backup",)))
    monkeypatch.setitem(sys.modules, "release", release)
    return calls


def enroll(packet_raw):
    result = control.run("enroll", packet_raw)
    assert result["result"]["id"] == PORTFOLIO_ID


def assert_static_profile(item):
    assert item["NetworkSettings"]["Networks"][NETWORK]["IPAMConfig"] == {
        "IPv4Address": STATIC_IP}
    assert item["NetworkSettings"]["Networks"][NETWORK]["NetworkID"] == NETWORK_ID
    assert item["NetworkSettings"]["Networks"][NETWORK]["IPAddress"] == STATIC_IP
    assert item["HostConfig"]["PortBindings"] == {}
    assert item["HostConfig"]["ReadonlyRootfs"] is True
    assert item["HostConfig"]["CapDrop"] == ["ALL"]


def current_portfolio():
    return ops.inspect(PORTFOLIO_NAME.lstrip("/"))


def test_recipe_accepts_openportfolio_static_ipv4_and_preserves_profile(tmp_path):
    item = portfolio(tmp_path)
    spec = ops.recipe("openportfolio", item)
    assert spec["HostConfig"]["NetworkMode"] == NETWORK
    assert spec["HostConfig"]["PortBindings"] == {}
    endpoint = spec["NetworkingConfig"]["EndpointsConfig"][NETWORK]
    assert endpoint["Aliases"] == ["portfolio-alias"]
    assert endpoint["IPAMConfig"] == {"IPv4Address": STATIC_IP}
    assert "IPAMConfig" not in spec["NetworkingConfig"]["EndpointsConfig"].get("ck-worker-internal", {})
    status = ops.isolation(item)
    assert status["networks"] == {
        NETWORK: {"network_id": NETWORK_ID, "ipam": {"IPv4Address": STATIC_IP}}}
    assert ops.network_identity(item) == status["networks"]


def test_create_sends_static_ipam_for_primary_endpoint(tmp_path, monkeypatch):
    item = portfolio(tmp_path)
    bodies = []
    monkeypatch.setattr(ops, "engine_create", lambda name, body: bodies.append(body) or "created")
    monkeypatch.setattr(ops, "docker", lambda *args, **kwargs: "")
    ops.create(PORTFOLIO_NAME.lstrip("/"), ops.recipe("openportfolio", item), IMAGE_OLD, lambda _: None)
    endpoint = bodies[0]["NetworkingConfig"]["EndpointsConfig"][NETWORK]
    assert endpoint["IPAMConfig"] == {"IPv4Address": STATIC_IP}
    assert endpoint["Aliases"] == ["portfolio-alias"]
    assert bodies[0]["HostConfig"]["PortBindings"] == {}
    assert len(bodies) == 1


def test_create_does_not_add_ipam_to_dynamic_existing_profile(monkeypatch):
    bodies = []
    monkeypatch.setattr(ops, "engine_create", lambda name, body: bodies.append(body) or "created")
    monkeypatch.setattr(ops, "docker", lambda *args, **kwargs: "")
    spec = ops.recipe("ck-mcp", container())
    ops.create("synology-mcp", spec, IMAGE_OLD, lambda _: None)
    endpoints = bodies[0]["NetworkingConfig"]["EndpointsConfig"]
    assert endpoints == {"primary": {"Aliases": []}}


@pytest.mark.parametrize("service", ["ck-mcp", "worker-mcp"])
def test_recipe_rejects_static_ipam_for_existing_services(service, tmp_path):
    item = container()
    item["NetworkSettings"]["Networks"]["primary"] = {
        "IPAMConfig": {"IPv4Address": STATIC_IP}, "NetworkID": NETWORK_ID}
    with pytest.raises(ops.Rejected, match="static network settings unsupported"):
        ops.recipe(service, item)


@pytest.mark.parametrize("ipam", [
    {"IPv4Address": ""},
    {"IPv4Address": "not-an-address"},
    {"IPv4Address": "10.253.255.2/29"},
    {"IPv4Address": "10.253.255.02"},
    {"IPv4Address": "0.0.0.0"},
    {"IPv4Address": "127.0.0.1"},
    {"IPv4Address": "169.254.1.1"},
    {"IPv4Address": "224.0.0.1"},
    {"IPv4Address": "255.255.255.255"},
    {"IPv6Address": "fd00::2"},
    {"IPv4Address": STATIC_IP, "IPv6Address": ""},
    {"IPv4Address": STATIC_IP, "LinkLocalIPs": []},
    {"Subnet": "10.253.255.0/29"},
])
def test_recipe_rejects_unsupported_ipam_profiles(tmp_path, ipam):
    item = portfolio(tmp_path)
    item["NetworkSettings"]["Networks"][NETWORK]["IPAMConfig"] = ipam
    with pytest.raises(ops.Rejected, match="static network settings unsupported"):
        ops.recipe("openportfolio", item)


@pytest.mark.parametrize("field, value", [
    ("Links", ["other:alias"]),
    ("DriverOpts", {"com.docker.network.endpoint.sysctls": "net.ipv4.conf.eth0.rp_filter=1"}),
])
def test_recipe_rejects_unpreserved_endpoint_options(tmp_path, field, value):
    item = portfolio(tmp_path)
    item["NetworkSettings"]["Networks"][NETWORK][field] = value
    with pytest.raises(ops.Rejected, match="static network settings unsupported"):
        ops.recipe("openportfolio", item)


def test_recipe_rejects_static_address_on_secondary_network(tmp_path):
    item = portfolio(tmp_path)
    item["NetworkSettings"]["Networks"]["secondary"] = {
        "IPAMConfig": {"IPv4Address": OTHER_IP}, "NetworkID": "c" * 64,
        "IPAddress": OTHER_IP, "Aliases": [], "Links": None, "DriverOpts": None}
    with pytest.raises(ops.Rejected, match="static network settings unsupported"):
        ops.recipe("openportfolio", item)


def test_discover_and_enroll_find_openportfolio_with_static_ipv4(portfolio_env):
    candidates = control.run("discover", b"")
    assert candidates == [{"service": "openportfolio", "id": PORTFOLIO_ID}]
    before = control.run("status", b"")
    assert "openportfolio" not in before["services"]
    assert before["candidates"] == [{"service": "openportfolio", "id": PORTFOLIO_ID,
                                     "network": {NETWORK: {
                                         "network_id": NETWORK_ID,
                                         "ipam": {"IPv4Address": STATIC_IP}}}}]
    enroll(packet("enroll", "openportfolio", PORTFOLIO_ID))
    after = control.run("status", b"")
    service = after["services"]["openportfolio"]
    assert service["managed"] and service["mounts_match"] and service["network_match"]
    assert service["current"]["isolation"]["networks"] == {
        NETWORK: {"network_id": NETWORK_ID, "ipam": {"IPv4Address": STATIC_IP}}}
    assert after["candidates"] == []
    assert json.loads((ops.DATA / "state.json").read_bytes())["enrolled"]["openportfolio"]["network"] == {
        NETWORK: {"network_id": NETWORK_ID, "ipam": {"IPv4Address": STATIC_IP}}}


def test_enrollment_plan_binds_candidate_network_identity(portfolio_env):
    raw = packet("enroll", "openportfolio", PORTFOLIO_ID)
    item = portfolio_env[PORTFOLIO_NAME.lstrip("/")]
    item["NetworkSettings"]["Networks"][NETWORK]["IPAMConfig"] = {"IPv4Address": OTHER_IP}
    item["NetworkSettings"]["Networks"][NETWORK]["IPAddress"] = OTHER_IP
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("enroll", raw)
    assert "openportfolio" not in control.run("status", b"")["services"]
    enroll(packet("enroll", "openportfolio", PORTFOLIO_ID))
    service = control.run("status", b"")["services"]["openportfolio"]
    assert service["network_match"] is True
    assert service["current"]["isolation"]["networks"][NETWORK]["ipam"] == {
        "IPv4Address": OTHER_IP}


def test_cli_plan_enroll_requires_discoverable_target_and_binds_network(
        portfolio_env, monkeypatch):
    monkeypatch.setattr(cli, "config", lambda: {})
    monkeypatch.setattr(cli, "invoke", lambda settings, action, raw=b"": control.run(action, raw))
    # Enrollment/IPAM test: do not read operator-local worker deployment artifacts in CI.
    monkeypatch.setattr(cli, "artifact_warnings", lambda settings, status: [])
    monkeypatch.setattr(sys, "argv", ["cli", "plan", "enroll", "openportfolio",
                                      "--target", "a" * 64])
    with pytest.raises(ops.Rejected, match="target is not eligible for enrollment"):
        cli.main()
    monkeypatch.setattr(sys, "argv", ["cli", "plan", "enroll", "openportfolio",
                                      "--target", PORTFOLIO_ID])
    plan = cli.main()
    assert plan["action"] == "enroll" and plan["target"] == PORTFOLIO_ID
    item = portfolio_env[PORTFOLIO_NAME.lstrip("/")]
    item["NetworkSettings"]["Networks"][NETWORK]["IPAMConfig"] = {"IPv4Address": OTHER_IP}
    item["NetworkSettings"]["Networks"][NETWORK]["IPAddress"] = OTHER_IP
    monkeypatch.setattr(sys, "argv", ["cli", "apply", "enroll", "openportfolio",
                                      "--target", PORTFOLIO_ID, "--approved", plan["plan"]])
    with pytest.raises(ops.Rejected, match="approval missing or plan changed"):
        cli.main()
    monkeypatch.setattr(sys, "argv", ["cli", "plan", "enroll", "openportfolio",
                                      "--target", PORTFOLIO_ID])
    plan = cli.main()
    monkeypatch.setattr(sys, "argv", ["cli", "apply", "enroll", "openportfolio",
                                      "--target", PORTFOLIO_ID, "--approved", plan["plan"]])
    assert cli.main()["operation"] == plan["plan"].split(".")[0]


def test_promote_preserves_static_ipam_and_rollback_restores_previous_profile(
        portfolio_env, monkeypatch):
    calls = engine(monkeypatch, portfolio_env)
    enroll(packet("enroll", "openportfolio", PORTFOLIO_ID))
    set_build()
    control.run("promote", packet("promote", "openportfolio"))
    current = current_portfolio()
    assert current["Id"] != PORTFOLIO_ID and current["Image"] == IMAGE_NEW
    assert_static_profile(current)
    assert control.run("status", b"")["services"]["openportfolio"]["network_match"] is True
    assert ("create", PORTFOLIO_NAME.lstrip("/")) in calls
    control.run("rollback", packet("rollback", "openportfolio"))
    restored = control.run("status", b"")["services"]["openportfolio"]
    assert restored["current"]["id"] == PORTFOLIO_ID
    assert restored["managed"] and restored["mounts_match"] and restored["network_match"]
    assert_static_profile(current_portfolio())


def test_configure_preserves_static_ipam(portfolio_env, monkeypatch):
    engine(monkeypatch, portfolio_env)
    enroll(packet("enroll", "openportfolio", PORTFOLIO_ID))
    overlay = {"environment": {"OPENPORTFOLIO_TRUSTED_PROXIES": "172.18.0.1/32"},
               "cpu_shares": 512}
    control.run("configure", packet("configure", "openportfolio", overlay))
    current = current_portfolio()
    assert current["Id"] != PORTFOLIO_ID
    assert_static_profile(current)
    assert current["HostConfig"]["CpuShares"] == 512
    assert "OPENPORTFOLIO_TRUSTED_PROXIES=172.18.0.1/32" in current["Config"]["Env"]
    assert control.run("status", b"")["services"]["openportfolio"]["network_match"] is True


@pytest.mark.parametrize("options, message", [
    ({"drop_ipam": True, "override_ip": "10.253.255.99"}, "candidate mismatch"),
    ({"override_ipam": {"IPv4Address": OTHER_IP}}, "candidate mismatch"),
    ({"network_id": "c" * 64}, "candidate network mismatch"),
])
def test_candidate_network_drift_is_rejected_and_rollback_recovers(
        portfolio_env, monkeypatch, options, message):
    engine(monkeypatch, portfolio_env, **options)
    enroll(packet("enroll", "openportfolio", PORTFOLIO_ID))
    set_build()
    with pytest.raises(ops.Rejected, match=message):
        control.run("promote", packet("promote", "openportfolio"))
    pending = control.run("status", b"")["pending"]
    assert pending["action"] == "promote"
    control.run("rollback", packet("rollback", "openportfolio"))
    restored = control.run("status", b"")["services"]["openportfolio"]
    assert restored["current"]["id"] == PORTFOLIO_ID
    assert restored["managed"] and restored["mounts_match"] and restored["network_match"]
    assert_static_profile(current_portfolio())


def test_candidate_address_conflict_at_start_is_rejected_and_rollback_recovers(
        portfolio_env, monkeypatch):
    engine(monkeypatch, portfolio_env, start_error=subprocess.CalledProcessError(1, ["docker", "start"]))
    enroll(packet("enroll", "openportfolio", PORTFOLIO_ID))
    set_build()
    with pytest.raises(subprocess.CalledProcessError):
        control.run("promote", packet("promote", "openportfolio"))
    assert control.run("status", b"")["pending"]["action"] == "promote"
    assert control.run("status", b"")["services"]["openportfolio"]["network_match"] is False
    control.run("rollback", packet("rollback", "openportfolio"))
    restored = control.run("status", b"")["services"]["openportfolio"]
    assert restored["current"]["id"] == PORTFOLIO_ID
    assert restored["network_match"] is True
    assert_static_profile(current_portfolio())


def test_candidate_create_failure_is_rejected_and_rollback_recovers(portfolio_env, monkeypatch):
    engine(monkeypatch, portfolio_env, create_error=ops.Rejected("container create failed"))
    enroll(packet("enroll", "openportfolio", PORTFOLIO_ID))
    set_build()
    with pytest.raises(ops.Rejected, match="container create failed"):
        control.run("promote", packet("promote", "openportfolio"))
    assert control.run("status", b"")["pending"]["action"] == "promote"
    assert control.run("status", b"")["services"]["openportfolio"]["network_match"] is False
    control.run("rollback", packet("rollback", "openportfolio"))
    restored = control.run("status", b"")["services"]["openportfolio"]
    assert restored["current"]["id"] == PORTFOLIO_ID
    assert restored["network_match"] is True
    assert_static_profile(current_portfolio())


def test_rollback_rejects_predecessor_network_drift(portfolio_env, monkeypatch):
    engine(monkeypatch, portfolio_env)
    enroll(packet("enroll", "openportfolio", PORTFOLIO_ID))
    set_build()
    control.run("promote", packet("promote", "openportfolio"))
    previous = portfolio_env[PORTFOLIO_NAME.lstrip("/") + "-nas-previous"]
    previous["NetworkSettings"]["Networks"][NETWORK]["NetworkID"] = "c" * 64
    with pytest.raises(ops.Rejected, match="predecessor network drift"):
        control.run("rollback", packet("rollback", "openportfolio"))
    assert control.run("status", b"")["services"]["openportfolio"]["current"]["id"] != PORTFOLIO_ID


def test_network_drift_blocks_actions_and_invalidates_plan(portfolio_env, monkeypatch):
    calls = engine(monkeypatch, portfolio_env)
    enroll(packet("enroll", "openportfolio", PORTFOLIO_ID))
    set_build()
    raw = packet("promote", "openportfolio")
    item = portfolio_env[PORTFOLIO_NAME.lstrip("/")]
    item["NetworkSettings"]["Networks"][NETWORK]["NetworkID"] = "c" * 64
    stale = control.run("status", b"")
    assert stale["services"]["openportfolio"]["network_match"] is False
    with pytest.raises(ops.Rejected, match="stale"):
        control.run("promote", raw)
    with pytest.raises(ops.Rejected, match="unmanaged or stopped container"):
        control.run("promote", packet("promote", "openportfolio"))
    assert ("backup",) not in calls and ("create", PORTFOLIO_NAME.lstrip("/")) not in calls


def test_existing_ck_worker_openclaw_network_profiles_are_unchanged(monkeypatch, tmp_path):
    for service in ("ck-mcp", "worker-mcp"):
        spec = ops.recipe(service, container())
        endpoints = spec["NetworkingConfig"]["EndpointsConfig"]
        assert endpoints["primary"] == {"Aliases": []}
        assert endpoints["ck-worker-internal"] == {"Aliases": ["test"]}
    openclaw = container("openclaw-gateway")
    openclaw["Mounts"] = []
    for index, destination in enumerate(ops.CLAW_DATA):
        path = tmp_path / str(index)
        path.mkdir()
        openclaw["Mounts"].append({"Type": "bind", "Destination": destination, "Source": str(path),
                                   "RW": True})
    spec = ops.recipe("openclaw", openclaw)
    assert spec["NetworkingConfig"]["EndpointsConfig"] == {
        "primary": {"Aliases": []}, "ck-worker-internal": {"Aliases": ["test"]}}
