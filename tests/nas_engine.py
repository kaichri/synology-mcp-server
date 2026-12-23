"""Synthetic Docker engine with real files and SQLite volumes for NAS administration tests."""
import copy
import json
import os
from pathlib import Path
import sqlite3
import sys
import tarfile
import time
from types import SimpleNamespace

import pytest

if sys.platform == "win32":
    pytest.skip("POSIX ownership, modes and locks", allow_module_level=True)

from test_nas_deployment import cli, container, control, ops, packet, system  # noqa: F401

resources = cli.resources
NAMES = {"ck-mcp": "synology-mcp", "worker-mcp": "worker-mcp", "openclaw": "openclaw-gateway",
         "openportfolio": "openportfolio-openportfolio-1"}
DATABASES = {"ck-mcp": "oauth.sqlite3", "worker-mcp": "worker.sqlite3", "openportfolio": "openportfolio.sqlite"}
# The allowlisted routes used by the lifecycle probes and their required scopes.
ROUTE_SCOPES = {"/api/v1/summary": "portfolio:read", "/api/v1/operations": "operations:prepare"}
OLD = "sha256:" + "1" * 64
NEW = "sha256:" + "2" * 64


TOKEN = "opk_" + "s" * 43
CLIENT = {"id": "ck-mcp-read", "keyId": "ck-mcp-read-20261222-aaaaaa", "tokenSha256": ops.digest(TOKEN.encode()),
          "scopes": ["portfolio:read"], "notBefore": "2026-12-22T00:00:00Z", "expiresAt": "2099-01-01T00:00:00Z"}
REVOKED = {"id": "other-client", "keyId": "other-1", "tokenSha256": "0" * 64, "revoked": True,
           "scopes": ["operations:prepare", "imports:preview"], "notBefore": "2026-12-22T00:00:00Z",
           "expiresAt": "2099-01-01T00:00:00Z"}


def image(digit):
    return "sha256:" + str(digit) * 64


def query(path, *statements):
    connection = sqlite3.connect(str(path))
    try:
        rows = [connection.execute(statement).fetchall() for statement in statements]
        connection.commit()
        return rows[-1]
    finally:
        connection.close()


class Engine:
    def __init__(self, items, root, monkeypatch):
        self.items, self.root, self.calls = items, root, []
        self.on_start = {}      # container name -> behavior of a newly created container
        self.fail = {}          # docker verb -> list of exceptions (None: succeed)
        self.builds = []        # outcomes of ops.candidate
        self.oauth = [401, 200, 200]
        self.count = 0
        self.fresh = set()
        self.clock = 1000.0
        self.portfolio = None   # what the running OpenPortfolio process knows
        self.requests = []
        monkeypatch.setattr(resources, "OPENPORTFOLIO_UID", os.getuid())
        monkeypatch.setattr(resources, "OPENPORTFOLIO_GID", os.getgid())
        monkeypatch.setattr(resources, "portfolio_request", self.portfolio_request)
        monkeypatch.setattr(resources, "registry_view", lambda item: ops.digest(ops.encode(self.registry_seen())))
        monkeypatch.setattr(resources, "time", SimpleNamespace(
            sleep=self.sleep, monotonic=lambda: self.clock, time=time.time, strftime=time.strftime,
            gmtime=time.gmtime))
        for name in ("docker", "inspect", "engine_create", "candidate", "backup"):
            monkeypatch.setattr(ops, name, getattr(self, name))
        monkeypatch.setattr(ops, "names", lambda: set(self.items))
        monkeypatch.setattr(resources, "ck_probe", lambda: list(self.oauth))
        monkeypatch.setattr(resources, "model_probe", lambda env: "available")
        monkeypatch.setattr(control.time, "sleep", lambda seconds: None)
        monkeypatch.setitem(sys.modules, "release", SimpleNamespace(
            healthy=self.healthy, runtime=self.runtime, image_id=lambda value: value))
        monkeypatch.setitem(sys.modules, "backup", SimpleNamespace(
            digest=lambda path: ops.digest(Path(path).read_bytes())))

    def find(self, key):
        if key in self.items:
            return key, self.items[key]
        return next((name, item) for name, item in self.items.items() if item["Id"] == key)

    def inspect(self, key):
        return copy.deepcopy(self.find(key)[1])

    def sleep(self, seconds):
        self.clock += seconds

    def start_portfolio(self, item):
        """Docker binds the inode of a file at start; a directory follows later renames."""
        source = Path(resources.registry_mount(item)["Source"])
        handle = None if source.is_dir() else source.open("rb")
        self.portfolio = {"source": source, "handle": handle, "loaded": None, "checked": None}

    def registry_seen(self):
        handle = self.portfolio["handle"]
        if handle is None:
            return json.loads((self.portfolio["source"] / "clients.json").read_bytes())
        handle.seek(0)
        return json.loads(handle.read())

    def portfolio_request(self, item, path, token=None):
        """Mirror the lazy five second reload of the OpenPortfolio registry."""
        if not self.items[NAMES["openportfolio"]]["State"]["Running"]:
            return None
        if path == "/healthz":
            return 200
        if token is None:
            return 401
        known = self.portfolio
        if known["checked"] is None or self.clock - known["checked"] >= 5:
            known.update(checked=self.clock, loaded=self.registry_seen())
        digest = ops.digest(token.encode())
        clients = [row for row in known["loaded"]["clients"]
                   if row["tokenSha256"] == digest and not row.get("revoked")]
        required = ROUTE_SCOPES.get(path)
        if not clients:
            status = 401
        elif required is None or not any(required in row["scopes"] for row in clients):
            status = 403
        else:
            status = 200
        self.requests.append((self.clock, status))
        return self.requests[-1][1]

    def data(self, service):
        return self.root / "volumes" / service / "_data"

    def database(self, service):
        return self.data(service) / DATABASES[service]

    def docker(self, *args, timeout=30, data=b""):
        self.calls.append(args)
        outcomes = self.fail.get(args[0])
        if outcomes:
            outcome = outcomes.pop(0)
            if outcome is not None:
                raise outcome
        if args[0] == "compose":
            return json.dumps({"services": json.loads(data)["services"]})
        if args[0] in ("start", "stop", "restart"):
            name, item = self.find(args[-1])
            running = args[0] != "stop"
            item["State"].update(Running=running, Status="running" if running else "exited")
            if running and name == NAMES["openportfolio"]:
                self.start_portfolio(item)
            if running:
                item["State"]["StartedAt"] = "2026-12-22T00:00:00Z"
                for info in item["NetworkSettings"]["Networks"].values():
                    info["NetworkID"] = info.get("NetworkID") or "net"
                if item["Id"] in self.fresh:
                    self.fresh.discard(item["Id"])
                    self.on_start.get(name, lambda value: None)(item)
        elif args[0] == "rename":
            name, item = self.find(args[1])
            assert args[2] not in self.items
            self.items[args[2]] = self.items.pop(name)
        elif args[:2] == ("network", "connect"):
            self.find(args[-1])[1]["NetworkSettings"]["Networks"][args[-2]] = {"Aliases": [], "NetworkID": ""}
        elif args[0] == "ps":
            volume = args[-1].split("=", 1)[1]
            return "\n".join(item["Id"] for item in self.items.values() if item["State"]["Running"] and
                             any(mount.get("Name") == volume for mount in item["Mounts"]))
        return ""

    def engine_create(self, name, body):
        self.calls.append(("create", name))
        self.count += 1
        host = copy.deepcopy(body["HostConfig"])
        mounts = []
        for mount in host["Mounts"]:
            mounts.append({"Type": mount["Type"], "Source": mount["Source"], "Destination": mount["Target"],
                           "RW": not mount.get("ReadOnly", False)})
            if mount["Type"] == "volume":
                mounts[-1].update(Name=mount["Source"], Source=str(self.root / "volumes" / mount["Source"] / "_data"))
        created = {
            "Id": "%064x" % (0xc0 + self.count), "Image": body["Image"], "RestartCount": 0, "Name": "/" + name,
            "Config": {key: copy.deepcopy(value) for key, value in body.items()
                       if key not in ("HostConfig", "NetworkingConfig", "Image")},
            "HostConfig": host, "Mounts": mounts,
            "State": {"Status": "created", "Running": False, "StartedAt": "0001-01-01T00:00:00Z",
                      "OOMKilled": False, "ExitCode": 0, "Health": {"Status": "healthy"}},
            "NetworkSettings": {"Networks": {network: dict(copy.deepcopy(info), NetworkID="") for network, info in
                                             body["NetworkingConfig"]["EndpointsConfig"].items()}},
        }
        created["Config"]["Image"] = body["Image"]
        self.items[name] = created
        self.fresh.add(created["Id"])
        return created["Id"]

    def candidate(self, service, payload, context):
        self.calls.append(("build", service))
        outcome = self.builds.pop(0) if self.builds else NEW
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def backup(self, service, operation, launcher, release):
        self.calls.append(("backup", service))
        outcomes = self.fail.get("backup")
        if outcomes:
            raise outcomes.pop(0)
        folder = ops.DATA / operation
        folder.mkdir(mode=0o700)
        members = [member for member in resources.group(service) if member in DATABASES]
        for member in members or [service]:
            with tarfile.open(str(folder / (member + ".tar")), "w") as archive:
                if member in DATABASES:
                    archive.add(str(self.data(member)), arcname="volume")
        (folder / "verified.json").write_bytes(ops.encode({
            "services": resources.group(service),
            "archives": {path.name: ops.digest(path.read_bytes()) for path in folder.glob("*.tar")}}))

    def healthy(self, kind, expected, wait=0):
        item = self.items[kind["container"]]
        if item["Image"] != expected or not item["State"]["Running"] or item["State"]["Health"]["Status"] != "healthy":
            raise RuntimeError("health gate")

    def runtime(self, kind):
        item = self.items[kind["container"]]
        return {"mounts": sorted(copy.deepcopy(item["Mounts"]), key=lambda mount: mount["Destination"]),
                "ports": item["HostConfig"].get("PortBindings"), "networks": sorted(item["NetworkSettings"]["Networks"])}

    def status(self):
        return control.read_status()[0]

    def state(self):
        return json.loads((ops.DATA / "state.json").read_bytes())

    def running(self):
        return {service: (self.items[name]["Id"], self.items[name]["Image"])
                for service, name in NAMES.items() if self.items[name]["State"]["Running"]}


def unhealthy(item):
    item["State"]["Health"]["Status"] = "unhealthy"


@pytest.fixture
def engine(system, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ops, "SERVICES", dict(NAMES))
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "worker_mcp_token").write_text("synthetic-execute-token")
    for number, (service, name) in enumerate(NAMES.items(), 1):
        item = system.setdefault(name, container())
        item.update(Id="%064x" % number, Name="/" + name, Image=OLD)
        item["Config"]["Hostname"] = item["Id"][:12]
        item["Config"]["Env"] = []
        item["HostConfig"]["Mounts"] = []
        if service in DATABASES:
            folder = tmp_path / "volumes" / service / "_data"
            folder.mkdir(parents=True)
            query(folder / DATABASES[service], "CREATE TABLE schema_version(version INTEGER)",
                  "INSERT INTO schema_version VALUES (1)", "CREATE TABLE rows(value TEXT)",
                  "INSERT INTO rows VALUES ('original')")
            item["Mounts"] = [{"Type": "volume", "Name": service, "Destination": "/data",
                               "Source": str(folder), "RW": True}]
        for mount in item["Mounts"]:
            item["HostConfig"]["Mounts"].append(
                {"Type": mount["Type"], "Target": mount["Destination"],
                 "Source": mount.get("Name") or mount["Source"], "ReadOnly": not mount["RW"]})
    token = {"Type": "bind", "Destination": resources.EXECUTE_TARGET, "RW": False,
             "Source": str(secrets / "worker_mcp_token")}
    system["synology-mcp"]["Mounts"].append(token)
    system["synology-mcp"]["HostConfig"]["Mounts"].append(
        {"Type": "bind", "Target": token["Destination"], "Source": token["Source"], "ReadOnly": True})
    portfolio = system[NAMES["openportfolio"]]
    registry = tmp_path / "private" / "openportfolio-api-clients.json"
    registry.parent.mkdir()
    registry.write_text(json.dumps({"version": 1, "clients": [CLIENT, REVOKED]}) + "\n")
    registry.chmod(0o600)
    portfolio["Config"]["Env"] = ["OPENPORTFOLIO_TRUSTED_PROXIES=172.18.0.1/32",
                                  resources.API_CLIENTS_ENV + "=" + ops.OPENPORTFOLIO_API_CLIENTS_TARGET]
    portfolio["Mounts"].append({"Type": "bind", "Destination": ops.OPENPORTFOLIO_API_CLIENTS_TARGET,
                                "Source": str(registry), "RW": False})
    portfolio["HostConfig"]["Mounts"].append({"Type": "bind", "Target": ops.OPENPORTFOLIO_API_CLIENTS_TARGET,
                                              "Source": str(registry), "ReadOnly": True})
    read_token = secrets / "openportfolio_read_token"
    read_token.write_text(TOKEN + "\n")
    read_token.chmod(0o600)
    portfolio["HostConfig"].update(CapDrop=["ALL"], ReadonlyRootfs=True, Memory=256 * 1024 * 1024)
    portfolio["NetworkSettings"]["Networks"] = {"primary": {
        "Aliases": ["portfolio"], "NetworkID": "net", "IPAMConfig": {"IPv4Address": "10.253.255.2"}}}
    for name in NAMES.values():
        for info in system[name]["NetworkSettings"]["Networks"].values():
            info["NetworkID"] = "net"
    result = Engine(system, tmp_path, monkeypatch)
    result.registry, result.token = registry, read_token
    result.start_portfolio(portfolio)
    state = result.state()
    baseline = json.loads((ops.BASE / "baseline.json").read_bytes())
    for service, name in NAMES.items():
        state["current"][service] = system[name]["Id"]
        if service == "openportfolio":
            state["enrolled"] = {service: {"name": name, "mounts": ops.mount_identity(system[name]),
                                           "network": ops.network_identity(system[name])}}
        else:
            baseline["mounts"][service] = ops.mount_identity(system[name])
    (ops.BASE / "baseline.json").write_bytes(ops.encode(baseline))
    control.save(state)
    status = result.status()
    assert all(row["managed"] and row["mounts_match"] and not row["restriction"]
               for row in status["services"].values()), status
    return result


def owned(path):
    info = os.stat(str(path))
    return info.st_uid, info.st_gid, info.st_mode & 0o777
