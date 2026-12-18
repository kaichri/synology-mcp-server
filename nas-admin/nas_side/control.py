"""Invoked only by the installed, argument-free sudo entry points."""
import contextlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, "/usr/local/lib/nas-ops")

import operations as ops
import resources

ACTIONS = resources.READS + resources.CHANGES
POLICY = Path("/etc/sudoers.d/nas-ops")
ARTIFACTS = ("control.py", "operations.py", "resources.py", "backup.py", "release.py",
             "ck-mcp.Dockerfile", "worker-mcp.Dockerfile", "openportfolio.Dockerfile")


def platform_id():
    return ops.digest(ops.encode([
        Path("/etc/VERSION").read_text(), sys.version,
        ops.docker("version", "--format", "{{.Server.Version}}"),
        ops.docker("--version"), ops.docker("compose", "version"),
        Path("/var/packages/ContainerManager/INFO").read_text(),
    ]))


def inventory():
    return {path.name: ops.digest(path.read_bytes()) for path in ops.BASE.iterdir()
            if path.name != "baseline.json"}


def baseline():
    result = {"platform": platform_id(), "files": inventory(), "containers": {}, "mounts": {},
              "installation": os.urandom(16).hex()}
    present = ops.names()
    for service, name in ops.SERVICES.items():
        ops.require(name in present and name + "-nas-previous" not in present,
                    "missing service or conflicting rollback container")
        item = ops.inspect(name)
        ops.require(item["State"]["Running"] and item["Config"].get("Healthcheck"),
                    "missing running container or healthcheck")
        if service in ("worker-mcp", "ck-mcp"):
            network = item["NetworkSettings"]["Networks"].get("ck-worker-internal", {})
            if network.get("NetworkID"):
                result["shared_network"] = network["NetworkID"]
        result["mounts"][service] = ops.mount_identity(item)
        result["containers"][service] = item["Id"]
    return result


def event(**record):
    with (ops.DATA / "audit.jsonl").open("ab") as stream:
        stream.write(ops.encode(dict(record, time=int(time.time()))) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def save(value):
    path = ops.DATA / "state.json"
    with path.with_suffix(".tmp").open("wb") as stream:
        stream.write(ops.encode(value))
        stream.flush()
        os.fsync(stream.fileno())
    path.with_suffix(".tmp").replace(path)
    fd = os.open(str(ops.DATA), os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_status():
    installation = json.loads((ops.BASE / "baseline.json").read_bytes())
    state = json.loads((ops.DATA / "state.json").read_bytes())
    for service, enrolled in state.get("enrolled", {}).items():
        ops.require(resources.additional(service) or service == "openportfolio", "invalid enrollment")
        ops.SERVICES[service] = enrolled["name"]
        installation["mounts"][service] = enrolled["mounts"]
    # Approved mount changes (configure) re-pin the managed container's mounts.
    installation["mounts"].update(state.get("mounts", {}))
    present = ops.names()
    services = {}
    for service, name in ops.SERVICES.items():
        item = ops.inspect(name) if name in present else None
        info = ops.summary(item) if item else None
        try:
            pinned = bool(item and ops.mount_identity(item) == installation["mounts"][service])
        except (ValueError, OSError):
            pinned = False
        restriction = None
        if item:
            info["isolation"] = ops.isolation(item)
            try:
                ops.recipe(service, item)
            except ops.Rejected as error:
                restriction = str(error)
            except OSError:
                restriction = "mount inaccessible"
        previous = name + "-nas-previous"
        saved = ops.summary(ops.inspect(previous)) if previous in present else None
        services[service] = {"current": info, "previous": saved,
                             "mounts_match": pinned, "restriction": restriction,
                             "managed": bool(info and info["id"] == state["current"][service])}
        if service == "ck-mcp" and item:
            # Metadata only; binds a plan to the exact token file without reading it.
            services[service]["precheck_token"] = resources.precheck_file(item)
    valid = installation["files"] == inventory() and POLICY.read_bytes() == (ops.BASE / "policy").read_bytes()
    platform = platform_id()
    artifacts = {name: installation["files"].get(name) for name in ARTIFACTS}
    return dict(services=services, pending=state["pending"], generation=state["generation"],
                installation=installation["installation"],
                platform=platform, integrity=valid, builds=state.get("builds", {}),
                last=state.get("last"), artifacts=artifacts, qualified=valid and
                state.get("platform", installation["platform"]) == platform), state


def request(action, raw, status):
    ops.require(len(raw) <= ops.MAX_REQUEST and action in resources.CHANGES, "invalid request")
    data = json.loads(raw)
    ops.require(set(data) == {"service", "approval", "payload"}, "invalid fields")
    service = data["service"]
    if action == "enroll":
        ops.require((resources.additional(service) or service == "openportfolio") and status["qualified"],
                    "unqualified enrollment")
    else:
        ops.require(service in ops.SERVICES and (status["qualified"] or
                    (action == "requalify" and status["integrity"])), "unqualified request")
    if resources.additional(service):
        ops.require(action in ("enroll", "start", "stop", "restart", "recover"), "stateless scope")
    ops.require(data["approval"] == approval(status, action, service, data["payload"]),
                "missing approval or stale plan")
    pending = status["pending"]
    if pending:
        ops.require(pending["service"] == service and action in ("rollback", "recover"),
                    "unresolved operation")
    if action == "recover":
        ops.require(pending, "no pending operation")
    payload = data["payload"]
    build = None
    if action in ("restore", "enroll"):
        ops.require(isinstance(payload, str) and len(payload) == 64 and
                    all(c in "0123456789abcdef" for c in payload), "invalid resource id")
    elif action in ("configure", "save-profile"):
        resources.validate_overlay(service, payload)
    elif action not in ("deploy", "build"):
        ops.require(payload is None, "unexpected payload")
    elif service == "openclaw":
        ops.require(isinstance(payload, str) and ops.DIGEST.fullmatch(payload),
                    "OpenClaw digest required")
    else:
        build = ops.context(service, payload)
    return service, payload, build


def approval(status, action, service, payload):
    return ops.digest(ops.encode([status, action, service, payload]))


def decode_request(role, raw):
    ops.require(len(raw) <= ops.MAX_REQUEST, "oversize request")
    data = json.loads(raw)
    ops.require(isinstance(data, dict), "invalid request")
    action = data.pop("action", None)
    allowed = resources.READS if role == "read" else resources.CHANGES
    ops.require(action in allowed, "wrong role")
    return action, ops.encode(data)


def archive(name, suffix, expected):
    target = name + suffix
    if target in ops.names():
        item = ops.inspect(target)
        ops.require(item["Id"] == expected and not item["State"]["Running"],
                    "unexpected retained container")
        ops.docker("rename", expected, target + "-" + expected[:12])


def run(action, raw):
    import backup
    import release

    status, state = read_status()
    if action in resources.READS:
        result = status
        if action == "discover":
            result = resources.discover()
        elif action == "export-image":
            service = json.loads(raw)["service"]
            ops.require(service in ("worker-mcp", "ck-mcp"), "unknown service")
            result = resources.image_export(service, status)
        elif action != "status":
            service = json.loads(raw)["service"]
            ops.require(service in ops.SERVICES, "unknown service")
            if action == "diagnose":
                ops.require(status["services"][service]["managed"], "unmanaged container")
                result = resources.diagnose(service, ops.inspect(ops.SERVICES[service]))
            elif action == "profiles":
                result = resources.profiles(service)
            else:
                result = resources.backups(service)
        event(action=action, result="ok")
        return result
    service, payload, build = request(action, raw, status)
    ops.require((ops.DATA / "installed").exists(), "activation incomplete")
    name = ops.SERVICES.get(service, service)
    profile = status["services"].get(service, {"current": None})
    previous = state["previous"].get(service)
    current = ops.inspect(name) if profile["current"] else None
    group = resources.group(service)
    if current:
        observed = dict(ops.summary(current), isolation=ops.isolation(current))
        ops.require(observed == profile["current"], "changed during preflight")
    if action == "enroll":
        current = resources.enrollment(service, payload)
        name = current["Name"].lstrip("/")
        ops.require(current["Id"] == payload, "wrong enrollment ID")
    elif action == "reconnect":
        ops.require(service in ("ck-mcp", "worker-mcp") and profile["managed"] and profile["mounts_match"],
                    "unmanaged network")
        shared = json.loads((ops.BASE / "baseline.json").read_bytes()).get("shared_network")
        ops.require(shared and "ck-worker-internal" not in current["NetworkSettings"]["Networks"] and
                    ops.docker("network", "inspect", "--format", "{{.Id}}", "ck-worker-internal") == shared,
                    "network already connected or changed")
    elif action == "requalify":
        ops.require(sys.version_info[:2] == (3, 8) and
                    ops.docker("version", "--format", "{{.Server.Version}}").startswith("24.0.") and
                    'productversion="7.4.1"' in Path("/etc/VERSION").read_text(),
                    "major or minor upgrade needs review")
        for key, info in status["services"].items():
            ops.require(info["managed"] and info["mounts_match"], "container drift")
            ops.recipe(key, ops.inspect(ops.SERVICES[key]))
    elif action in ("backup", "deploy", "configure", "promote"):
        for member in group:
            info = status["services"][member]
            ops.require(info["managed"] and info["mounts_match"] and info["current"]["status"] == "running",
                        "unmanaged or stopped container")
            ops.recipe(member, ops.inspect(ops.SERVICES[member]))
        if action == "configure":
            resources.overlay(service, current, payload)
            added = resources.precheck_mount(service, current)
        if action == "promote":
            ops.require(service in status["builds"], "no prepared image")
        if service == "worker-mcp" and action != "backup":
            ops.require(resources.model_probe(resources.environment(current)) == "available",
                        "worker model unavailable")
    elif action in ("start", "stop", "restart", "build", "restore", "save-profile", "repair-permissions"):
        if action in ("start", "stop", "restart", "build"):
            ops.require(profile["managed"] and profile["mounts_match"], "service drift")
            ops.recipe(service, current)
        elif action == "restore":
            ops.require(any(row["id"] == payload for row in resources.backups(service)), "backup not found")
    elif action == "rollback":
        saved = ops.inspect(name + "-nas-previous")
        ops.require(saved["Id"] == previous and not saved["State"]["Running"],
                    "unmanaged predecessor")
        ops.recipe(service, saved)
        installation = json.loads((ops.BASE / "baseline.json").read_bytes())
        pinned = (state.get("previous_mounts", {}).get(service) or installation["mounts"].get(service)
                  or state["enrolled"][service]["mounts"])
        ops.require(ops.mount_identity(saved) == pinned, "predecessor mount drift")
        ops.require(not current or profile["managed"] or
                    (state["pending"] or {}).get("replacement") == current["Id"],
                    "unexpected replacement")
    else:
        # Only resume known containers, never accept a new deployment baseline.
        for member in group:
            info = status["services"][member]
            ops.require(info["managed"] and info["mounts_match"], "rollback required")
            ops.recipe(member, ops.inspect(ops.SERVICES[member]))

    operation = json.loads(raw)["approval"]
    event(action=action, service=service, operation=operation, result="started",
          before=profile["current"], target=payload if isinstance(payload, str)
          else (payload or {}).get("revision"))
    state["generation"] += 1
    pending = state["pending"] or {}
    state["pending"] = dict(pending, service=service, action=action, operation=operation)
    save(state)

    def checkpoint(container_id):
        if action == "rollback":
            state["current"][service] = container_id
            state["previous"].pop(service, None)
            # Pin the predecessor in the same write, so a failed start stays recoverable.
            state.setdefault("mounts", {})[service] = pinned
            state.get("previous_mounts", {}).pop(service, None)
        else:
            state["pending"]["replacement"] = container_id
        save(state)

    if action == "enroll":
        state.setdefault("enrolled", {})[service] = dict(name=name, mounts=ops.mount_identity(current))
        state.get("mounts", {}).pop(service, None)
    elif action == "reconnect":
        ops.docker("network", "connect", "--alias", name, shared, current["Id"])
        ops.recipe(service, ops.inspect(name))
    elif action == "save-profile":
        resources.save_profile(service, payload)
    elif action == "repair-permissions":
        resources.repair_permissions(service)
    elif action == "requalify":
        state["platform"] = status["platform"]
    elif action == "restore":
        resources.restore(service, payload, operation, backup)
    elif action == "build":
        image = ops.candidate(service, payload, build)
        state.setdefault("builds", {})[service] = image
    elif action in ("start", "stop", "restart"):
        ops.docker(action, current["Id"], timeout=120)
        if action != "stop":
            release.healthy({"container": name}, current["Image"], wait=125)
    elif action == "backup":
        ops.backup(service, operation, backup, release)
    elif action in ("deploy", "promote", "configure"):
        if action == "configure":
            image = current["Image"]
        elif action == "promote":
            image = status["builds"][service]
            ops.require(release.image_id(image) == image, "prepared image missing")
        else:
            image = ops.candidate(service, payload, build)
        ops.require(action == "configure" or image != current["Image"], "already deployed")
        ops.backup(service, operation, backup, release)
        archive(name, "-nas-previous", previous)
        state["previous"][service] = current["Id"]
        # The running container still carries the pinned mounts (checked in preflight).
        state.setdefault("previous_mounts", {})[service] = ops.mount_identity(ops.inspect(name))
        state["pending"]["candidate"] = image
        save(state)
        if action == "configure" and added:
            # Re-check the approved file right before and after the cutover (Docker binds at start).
            unchanged = lambda: (resources.precheck_file(current) or {}).get("identity") == \
                profile["precheck_token"]["identity"] and resources.precheck_safe(resources.precheck_file(current))
            ops.require(unchanged(), "precheck token file changed")
        ops.switch(service, image, current, release, checkpoint)
        if action == "configure" and added:
            ops.require(unchanged(), "precheck token file changed during cutover")
        if service == "ck-mcp":
            ops.require(resources.ck_probe() == [401, 200, 200], "OAuth acceptance failed")
        if action == "configure":
            resources.save_profile(service, payload)
    elif action == "rollback":
        archive(name, "-nas-failed", state["failed"].get(service))
        if current:
            state["failed"][service] = current["Id"]
        save(state)
        ops.rollback(service, saved, current, release, checkpoint)
    else:
        for member in reversed(group):
            target = ops.SERVICES[member]
            item = ops.inspect(target)
            if not item["State"]["Running"]:
                ops.docker("start", item["Id"], timeout=90)
            release.healthy({"container": target}, item["Image"], wait=125)
    result = ops.summary(ops.inspect(name)) if current or action == "rollback" else None
    if action in ("deploy", "configure", "promote", "enroll", "rollback"):
        state["current"][service] = result["id"]
    if action in ("deploy", "configure", "promote"):
        state.setdefault("mounts", {})[service] = ops.mount_identity(ops.inspect(name))
    state["last"] = dict(operation=operation, action=action, service=service)
    event(action=action, service=service, operation=operation, result="ok", after=result)
    state["pending"] = None
    save(state)
    return {"operation": operation, "result": result}


def main():
    import fcntl

    os.umask(0o077)
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin:/usr/local/bin", HOME=str(ops.BASE),
                      DOCKER_HOST="unix:///var/run/docker.sock", LC_ALL="C")
    os.chdir(ops.BASE)
    if len(sys.argv) != 2 or sys.argv[1] not in ("read", "write") or os.geteuid() != 0:
        return 2
    action = sys.argv[1]
    try:
        signal.alarm(45)
        request_bytes = sys.stdin.buffer.read(ops.MAX_REQUEST + 1)
        signal.alarm(0)
        action, raw = decode_request(action, request_bytes)
        with contextlib.ExitStack() as stack:
            if action in resources.CHANGES:
                signal.signal(signal.SIGHUP, signal.SIG_IGN)
                for path in [ops.DATA / "lock", "/tmp/worker-install.lock", "/tmp/ck-gateway.lock"]:
                    fd = os.open(str(path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                    stack.callback(os.close, fd)
                    ops.require(os.fstat(fd).st_uid == 0, "foreign lock")
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = run(action, raw)
        print(json.dumps(result))
        return 0
    except Exception as error:
        # Never forward Docker stderr, environment, paths or untrusted payloads.
        reason = type(error).__name__
        if isinstance(error, ops.Rejected):
            reason = str(error)
        elif isinstance(error, subprocess.CalledProcessError):
            reason = "docker-" + str(error.cmd[1]) + "-failed"
        event(action=action, result="rejected-or-failed", reason=reason)
        print(json.dumps({"error": reason}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
