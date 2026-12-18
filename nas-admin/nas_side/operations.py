"""Fixed NAS operations. DSM Python 3.8, standard library only."""
import base64
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tarfile

BASE = Path("/usr/local/lib/nas-ops")
DATA = Path("/volume1/@nas-ops")
DOCKER = "/var/packages/ContainerManager/target/usr/bin/docker"
SERVICES = {"ck-mcp": "synology-mcp", "worker-mcp": "worker-mcp",
            "openclaw": "openclaw-gateway"}
CLAW = "ghcr.io/openclaw/openclaw@"
CLAW_DATA = ("/home/node/.openclaw", "/home/node/.openclaw/workspace",
             "/home/node/.config/openclaw")
MAX_REQUEST = 8 * 1024 * 1024
# Read-only mounts a configure may add. Kept in step with resources.PRECHECK_TARGET.
ADDABLE_MOUNTS = {"ck-mcp": {"/run/secrets/worker_precheck_token"}}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
SOURCE = {
    "ck-mcp": re.compile(r"(?:[a-z][a-z0-9_]*\.py|requirements\.txt)"),
    "worker-mcp": re.compile(r"(?:go\.(?:mod|sum)|(?:cmd|internal)/(?:[\w-]+/)*[\w-]+\.go)", re.ASCII),
    "openportfolio": re.compile(r"(?:go\.(?:mod|sum)|web/embed\.go|(?:cmd|internal|frontend)/"
                                r"(?:[\w-]+/)*[\w.-]+\.(?:go|sql|tsx?|js|json|css|html|svg))", re.ASCII),
}


class Rejected(ValueError):
    """Only static, non-sensitive reasons may be returned to the caller."""


def require(ok, message):
    if not ok:
        raise Rejected(message)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def docker(*args, timeout=30, data=b""):
    result = subprocess.run([DOCKER, *args], input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=timeout, check=True)
    return result.stdout.decode().strip()


def inspect(name):
    return json.loads(docker("container", "inspect", name))[0]


def names():
    return set(docker("ps", "-a", "--format", "{{.Names}}").splitlines())


def summary(item):
    state = item["State"]
    health = state.get("Health", {})
    return dict(id=item["Id"], image=item["Image"], status=state["Status"],
                health=health.get("Status", "none"), failing_streak=health.get("FailingStreak", 0),
                probe_exit_codes=[entry["ExitCode"] for entry in health.get("Log", [])[-5:]],
                restarts=item["RestartCount"], oom=state["OOMKilled"],
                exit_code=state["ExitCode"])


def isolation(item):
    host = item["HostConfig"]
    networks = item["NetworkSettings"]["Networks"]
    mode = host["NetworkMode"]
    primary = next((name for name, info in networks.items()
                    if mode == name or (mode and mode == info.get("NetworkID"))), None)
    if mode in ("host", "none") or primary in ("host", "none"):
        primary = None
    ipc = host.get("IpcMode")
    return {
        "primary": primary,
        "ipc": ipc if ipc in ("private", "shareable", "none", "") else "unsupported",
        "no_new_privileges": any(option in ("no-new-privileges", "no-new-privileges:true",
                                             "no-new-privileges=true")
                                 for option in host.get("SecurityOpt") or []),
    }


def recipe(service, item):
    """Reuse the running container's effective configuration, never project files."""
    host = item["HostConfig"]
    config = item["Config"]
    require(not any(host.get(k) for k in (
        "Privileged", "Devices", "DeviceRequests", "CapAdd", "VolumesFrom",
        "ContainerIDFile", "Links", "PidMode", "UTSMode", "CgroupParent"
    )), "unsupported host access")
    limits = isolation(item)
    require(limits["primary"], "unknown primary network")
    require(limits["ipc"] != "unsupported", "unsupported IPC namespace")
    require(limits["no_new_privileges"], "missing no-new-privileges")
    host = dict(host, NetworkMode=limits["primary"])
    require(config.get("User", "").split(":")[0] not in ("", "root", "0"),
            "container must run unprivileged")
    require(host["RestartPolicy"]["Name"] in ("unless-stopped", "no"),
            "unsafe restart policy")
    mounts = {}
    for mount in item["Mounts"]:
        if mount["Type"] == "tmpfs":
            continue
        target = mount["Destination"]
        require(mount["Type"] in ("bind", "volume") and target not in mounts,
                "unexpected mount")
        if mount["Type"] == "bind":
            path = Path(mount["Source"])
            require(path.is_absolute() and path.resolve(strict=True) == path and
                    (path.is_dir() or path.is_file()) and
                    (not mount["RW"] or (service == "openclaw" and target in CLAW_DATA)
                     or (service == "ck-mcp" and target == "/openclaw-job-configs")),
                    "unsafe bind mount")
        mounts[target] = mount["Source"]
    if service == "openclaw":
        require(set(CLAW_DATA) <= set(mounts), "OpenClaw data mounts missing")
    elif service == "openportfolio":
        require(set(mounts) == {"/data"} and host["ReadonlyRootfs"] and
                all(m["Type"] in ("tmpfs", "volume") for m in item["Mounts"]),
                "unexpected portfolio storage")
    elif service in SOURCE:
        require("ck-worker-internal" in item["NetworkSettings"]["Networks"] and
                "/data" in mounts, "missing network or data volume")
    endpoints = {}
    for network, info in item["NetworkSettings"]["Networks"].items():
        require(not info.get("IPAMConfig") and not info.get("Links"),
                "static network settings unsupported")
        aliases = [a for a in info.get("Aliases") or [] if a != item["Id"][:12]]
        endpoints[network] = {"Aliases": aliases}
    spec = dict(config, HostConfig=host, NetworkingConfig={"EndpointsConfig": endpoints})
    spec.pop("Image")
    if spec["Hostname"] == item["Id"][:12]:
        spec["Hostname"] = ""
    # Compose stores the image ID in a generated label.
    spec["Labels"] = dict(spec.get("Labels") or {})
    spec["Labels"].pop("com.docker.compose.image", None)
    return spec


def mount_identity(item):
    """Pin endpoints including bind inodes. Never read credentials into a plan."""
    mounts = {}
    for mount in item["Mounts"]:
        entry = [mount["Type"], mount["Source"], mount["RW"]]
        if mount["Type"] == "bind":
            path = Path(mount["Source"])
            require(path.resolve(strict=True) == path, "redirected bind")
            info = path.lstat()
            entry.extend([info.st_dev, info.st_ino])
        mounts[mount["Destination"]] = entry
    return digest(encode(mounts))


def context(service, payload):
    """Rebuild a small regular-file-only Docker context. No uploaded archive extraction."""
    require(set(payload) == {"revision", "files"} and
            re.fullmatch("[0-9a-f]{40}", payload["revision"]), "invalid source revision")
    files = payload["files"]
    require(isinstance(files, dict) and 0 < len(files) <= 512, "invalid source inventory")
    required = {"ck-mcp": {"requirements.txt", "server.py"},
                "worker-mcp": {"go.mod", "go.sum", "cmd/worker-mcp/main.go"},
                "openportfolio": {"go.mod", "go.sum", "web/embed.go", "frontend/package.json"}}[service]
    require(required <= set(files), "incomplete source")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, value in files.items():
            require(len(name) <= 160 and SOURCE[service].fullmatch(name), "unsupported source")
            content = base64.b64decode(value, validate=True)
            require(not name.endswith(".go") or b"\r\n" not in content, "CRLF Go source rejected")
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))
        archive.add(str(BASE / (service + ".Dockerfile")), arcname="Dockerfile")
    return output.getvalue()


def candidate(service, payload, build_context):
    if service == "openclaw":
        reference = CLAW + payload
        docker("pull", reference, timeout=900)
    else:
        revision = payload["revision"]
        reference = "nas-ops-" + service + ":" + revision
        options = []
        if service in ("ck-mcp", "worker-mcp"):
            options = ["--build-arg", "SOURCE_SHA=" + revision,
                       "--build-arg", "VERSION=git-" + revision[:12]]
        docker("build", "-q", "-t", reference, *options, "-", data=build_context, timeout=1800)
    image = json.loads(docker("image", "inspect", reference))[0]
    require(DIGEST.fullmatch(image["Id"]) and not image["Config"].get("Volumes"),
            "unsupported candidate volumes or id")
    return image["Id"]


def engine_create(name, body):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(90)
        sock.connect("/var/run/docker.sock")
        conn = http.client.HTTPConnection("localhost")
        conn.sock = sock
        conn.request("POST", "/v1.43/containers/create?name=" + name,
                     body=encode(body), headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        require(response.status == 201, "container create failed")
        return json.load(response)["Id"]


def create(name, spec, image, checkpoint):
    """Engine 24 accepts only one endpoint at create time."""
    primary = spec["HostConfig"]["NetworkMode"]
    networks = spec["NetworkingConfig"]["EndpointsConfig"]
    body = dict(spec, Image=image, NetworkingConfig={"EndpointsConfig": {primary: networks[primary]}})
    body["Labels"]["com.docker.compose.image"] = image
    created = engine_create(name, body)
    checkpoint(created)
    for network, info in networks.items():
        if network != primary:
            aliases = []
            for alias in info["Aliases"]:
                aliases.extend(["--alias", alias])
            docker("network", "connect", *aliases, "--", network, created)
    return created


def verify_backup(folder, service, launcher):
    import resources

    paths = {"openclaw": CLAW_DATA, "openportfolio": ("/data",)}.get(service)
    if paths:
        for index, target in enumerate(paths):
            path = folder / ("data-%d.tar" % index)
            with path.open("xb") as stream:
                subprocess.run([DOCKER, "cp", "-a", SERVICES[service] + ":" + target, "-"],
                               stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.DEVNULL,
                               check=True, timeout=1200)
                os.fsync(stream.fileno())
            with tarfile.open(str(path), "r:") as archive:
                require(archive.next() is not None, "empty data archive")
                for member in archive:
                    require(not member.isdev() and not member.name.startswith("/") and
                            ".." not in Path(member.name).parts, "invalid archive")
    else:
        for source, volume, database, oauth in launcher.locate(DOCKER):
            launcher.snapshot(source, folder, volume, database, oauth)
    report = {p.name: launcher.digest(p) for p in folder.glob("*.tar")}
    require(len(report) == (len(paths) if paths else 2), "missing archives")
    with (folder / "verified.json").open("xb") as stream:
        stream.write(encode({"archives": report, "services": resources.group(service)}))
        os.fsync(stream.fileno())


def backup(service, op, launcher, release):
    import resources

    group = resources.group(service)
    folder = DATA / op
    folder.mkdir(mode=0o700)
    running = {s: inspect(SERVICES[s]) for s in group}
    try:
        for key, item in running.items():
            if item["State"]["Running"]:
                docker("stop", "--time", "30", item["Id"], timeout=90)
        verify_backup(folder, service, launcher)
    finally:
        failed = []
        for key, item in reversed(list(running.items())):
            if item["State"]["Running"]:
                try:
                    docker("start", item["Id"], timeout=90)
                    release.healthy({"container": SERVICES[key]}, item["Image"], wait=125)
                except Exception:
                    failed.append(key)
        require(not failed, "restart after backup failed")


def switch(service, image, old, release, checkpoint):
    name = SERVICES[service]
    profile = {"container": name}
    bindings = release.runtime(profile)
    spec = recipe(service, old)
    running = inspect(name)
    require(running["Id"] == old["Id"], "container changed")
    # A configure may add exactly the declared read-only mounts, never remove or change one.
    before = {m["Destination"]: m for m in running["Mounts"]}
    planned = {m["Destination"]: m for m in old["Mounts"]}
    added = set(planned) - set(before)
    require(all(planned.get(d) == m for d, m in before.items()) and added <= ADDABLE_MOUNTS.get(service, set())
            and all(planned[d]["Type"] == "bind" and not planned[d]["RW"] for d in added),
            "unexpected mount change")
    docker("stop", "--time", "30", old["Id"], timeout=90)
    docker("rename", old["Id"], name + "-nas-previous")
    created = create(name, spec, image, checkpoint)
    check = inspect(created)
    require(check["Image"] == image and check["HostConfig"]["PortBindings"] ==
            old["HostConfig"]["PortBindings"] and check["Config"]["User"] ==
            old["Config"]["User"] and mount_identity(check) == mount_identity(old),
            "candidate mismatch")
    recipe(service, check)
    docker("start", created, timeout=90)
    release.healthy(profile, image, wait=125)
    after = release.runtime(profile)
    extra = [m for m in after["mounts"] if m["Destination"] in added]
    after["mounts"] = [m for m in after["mounts"] if m["Destination"] not in added]
    require(after == bindings and len(extra) == len(added) and
            all(m["Type"] == "bind" and not m["RW"] and m["Source"] == planned[m["Destination"]]["Source"]
                for m in extra), "runtime bindings changed")


def downgrade_worker_ledger(current, previous):
    """Convert a v0.0.6 schema 3 ledger back to schema 2 before an older image
    starts. Images without the contract label never wrote schema 3. A current
    image without it needs no conversion. A predecessor with the same contract
    reads schema 3 itself, so the ledger stays as it is; the conversion would
    also refuse an unresolved order and leave the Worker stopped. Failure stops
    the rollback before the old container is renamed or started."""
    key = "worker-mcp.ledger-downgrade"
    support = (current["Config"].get("Labels") or {}).get(key)
    if support is None or (previous["Config"].get("Labels") or {}).get(key) == support == "3-to-2":
        return None
    require(support == "3-to-2", "unsupported ledger downgrade contract")
    data = next((m for m in current["Mounts"]
                 if m["Destination"] == "/data" and m["Type"] == "volume"), None)
    require(data and data.get("Source"), "worker data volume missing")
    env = dict(entry.split("=", 1) for entry in current["Config"].get("Env") or []
               if "=" in entry)
    database = env.get("WORKER_DB_PATH", "/data/worker.sqlite3")
    require(database == "/data/worker.sqlite3" or
            (database.startswith("/data/") and ".." not in Path(database).parts),
            "unsupported worker database path")
    user = current["Config"].get("User", "")
    require(user and user.split(":")[0] not in ("", "root", "0"),
            "worker container must run unprivileged")
    return docker("run", "--rm", "--network", "none", "--read-only",
                  "--security-opt", "no-new-privileges", "--user", user,
                  "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
                  "--volume", data["Source"] + ":/data",
                  current["Image"], "downgrade", database, timeout=300)


def rollback(service, previous, current, release, checkpoint):
    name = SERVICES[service]
    if current:
        require(current["Id"] != previous["Id"], "invalid predecessor")
        docker("stop", "--time", "30", current["Id"], timeout=90)
        if service == "worker-mcp":
            downgrade_worker_ledger(current, previous)
        docker("rename", current["Id"], name + "-nas-failed")
    docker("rename", previous["Id"], name)
    checkpoint(previous["Id"])
    docker("start", previous["Id"], timeout=90)
    release.healthy({"container": name}, previous["Image"], wait=125)
