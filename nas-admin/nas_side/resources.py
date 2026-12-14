"""Resource policies shared by the read and change entry points."""
from collections import Counter
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
from urllib.parse import urlsplit

import operations as ops

LIMITS = {
    "ck-mcp": {"WORKER_MCP_MAX_OUTPUT_TOKENS": 16384, "WORKER_MCP_MAX_TIMEOUT_MS": 210000,
               "WORKER_MCP_DEADLINE_SECONDS": 240, "WORKER_MCP_CONNECT_TIMEOUT_SECONDS": 30},
    "worker-mcp": {"WORKER_DEFAULT_OUTPUT_TOKENS": 16384, "WORKER_MAX_OUTPUT_TOKENS": 16384,
                   "WORKER_DEFAULT_TIMEOUT_MS": 210000, "WORKER_MAX_TIMEOUT_MS": 210000,
                   "WORKER_LOCAL_CALL_TIMEOUT_MS": 210000},
}
READS = ("status", "diagnose", "backups", "profiles", "discover")
CHANGES = ("build", "deploy", "promote", "configure", "start", "stop", "restart",
           "backup", "restore", "rollback", "recover", "requalify", "enroll",
           "save-profile", "repair-permissions", "reconnect")


def group(service):
    if service in ("ck-mcp", "worker-mcp"):
        return ["ck-mcp", "worker-mcp"]
    return [service]


def additional(service):
    return bool(re.fullmatch(r"nas-app-[a-z0-9][a-z0-9-]{0,38}", service))


def discover():
    """Only explicitly eligible containers, never a general Docker inventory."""
    candidates = []
    for name in sorted(ops.names()):
        if name in ops.SERVICES.values() or name.endswith(("-nas-previous", "-nas-failed")):
            continue
        if name in ("openportfolio", "openportfolio-openportfolio-1"):
            service = "openportfolio"
        elif additional(name):
            service = name
        else:
            continue
        item = ops.inspect(name)
        try:
            enrollment(service, item["Id"])
        except ops.Rejected:
            continue
        candidates.append({"service": service, "id": item["Id"]})
    return candidates


def enrollment(service, resource_id):
    """An independent Docker administrator explicitly opts a container in by label."""
    ops.require((additional(service) or service == "openportfolio") and service not in ops.SERVICES,
                "invalid new service")
    item = ops.inspect(resource_id)
    config = item["Config"]
    if service == "openportfolio":
        labels = config.get("Labels") or {}
        ops.require(item["Name"] in ("/openportfolio", "/openportfolio-openportfolio-1") and
                    labels.get("com.docker.compose.project") == service and
                    labels.get("com.docker.compose.service") == service and
                    "ALL" in (item["HostConfig"]["CapDrop"] or []) and
                    item["State"]["Running"] and config.get("Healthcheck"), "wrong portfolio project")
        ops.recipe(service, item)
        return item
    ops.require(item["Name"] == "/" + service and
                config["Labels"].get("io.ck.nas-ops") == "managed" and
                config.get("Healthcheck") and item["State"]["Running"] and
                not item["Mounts"] and "ALL" in (item["HostConfig"]["CapDrop"] or []),
                "only opt-in stateless services are eligible")
    ops.recipe(service, item)
    return item


def environment(item):
    return dict(value.split("=", 1) for value in item["Config"]["Env"] if "=" in value)


def model_probe(env):
    """Query only the configured LAN model catalog. No redirect, credentials or inference."""
    try:
        url = urlsplit(env["WORKER_LOCAL_BASE_URL"])
        address = ipaddress.IPv4Address(url.hostname)
        if not (url.scheme == "http" and url.path.rstrip("/") == "/v1" and
                any(address in ipaddress.ip_network(cidr) for cidr in
                    ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
            return "unsupported"
        conn = http.client.HTTPConnection(str(address), url.port or 80, timeout=5)
        try:
            conn.request("GET", "/v1/models")
            response = conn.getresponse()
            if response.status != 200:
                return "unavailable"
            catalog = json.loads(response.read(1048576))
        finally:
            conn.close()
        models = catalog.get("data") or catalog.get("models") or []
        return "available" if any(m.get("id") == env["WORKER_LOCAL_MODEL"]
                                  for m in models) else "missing"
    except (OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException):
        return "unavailable"


def ck_probe():
    codes = []
    for path in ("/mcp", "/.well-known/oauth-protected-resource",
                 "/.well-known/oauth-authorization-server"):
        conn = http.client.HTTPConnection("127.0.0.1", 8001, timeout=4)
        try:
            conn.request("GET", path)
            codes.append(conn.getresponse().status)
        except (OSError, http.client.HTTPException):
            codes.append(None)
        finally:
            conn.close()
    return codes


def log_summary(raw):
    counts = Counter()
    fingerprints = Counter()
    for line in raw.splitlines():
        terms = re.findall(rb"\b(?:error|exception|denied|timeout|refused|failed|oom|warning|"
                           rb"mismatch|invalid|unavailable|database|locked|expired|tls|permission|"
                           rb"traceback|panic|retry|unauthorized|forbidden|missing)\b", line.lower())
        counts.update(t.decode() for t in terms)
        if terms:
            fingerprints[hashlib.sha256(re.sub(rb"\d+", b"#", line)).hexdigest()[:16]] += 1
    return {"terms": dict(counts), "patterns": fingerprints.most_common(10)}


def diagnose(service, item):
    host = item["HostConfig"]
    env = environment(item)
    logs = subprocess.run([ops.DOCKER, "logs", "--tail", "200", "--since", "2h", item["Id"]],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=15)
    mounts = []
    for mount in item["Mounts"]:
        report = {"type": mount["Type"], "target": mount["Destination"], "rw": mount["RW"]}
        if mount["Type"] in ("bind", "volume"):
            try:
                meta = Path(mount["Source"]).lstat()
                report.update(uid=meta.st_uid, gid=meta.st_gid, mode=oct(stat.S_IMODE(meta.st_mode)))
            except OSError:
                report["missing"] = True
        mounts.append(report)
    details = {
        "mounts": mounts, "disk_free": shutil.disk_usage(ops.DATA).free,
        "isolation": ops.isolation(item),
        "networks": sorted(item["NetworkSettings"]["Networks"]),
        "ports": {key: [v["HostIp"] in ("", "0.0.0.0", "::") for v in group or []]
                  for key, group in (host["PortBindings"] or {}).items()},
        "memory": host["Memory"], "cpu_shares": host["CpuShares"],
        "limits": {key: int(env[key]) for key in LIMITS.get(service, {})
                   if re.fullmatch("[0-9]{1,9}", env.get(key, ""))},
        "compose": ops.docker("compose", "version", "--short"),
        "compose_files": len([name for name in (item["Config"].get("Labels") or {}).get(
            "com.docker.compose.project.config_files", "").split(",") if name]),
        "logs": log_summary(logs.stdout) if not logs.returncode else "unavailable",
    }
    if service == "worker-mcp":
        details["model"] = model_probe(env)
    if service == "ck-mcp":
        details["oauth_status"] = ck_probe()
    return details


def validate_overlay(service, changes):
    ops.require(isinstance(changes, dict) and changes and
                set(changes) <= {"environment", "cpu_shares", "mem_limit"}, "unsupported Compose field")
    patch = changes.get("environment", {})
    ops.require(isinstance(patch, dict), "invalid environment")
    for key, value in patch.items():
        if service == "worker-mcp" and key == "WORKER_LOCAL_MODEL":
            ops.require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,126}", value),
                        "invalid model identifier")
            continue
        maximum = LIMITS.get(service, {}).get(key, 0)
        ops.require(type(value) is int and 0 < value <= maximum, "unsupported setting")
    for key, low, high in (("cpu_shares", 2, 2048), ("mem_limit", 134217728, 2147483648)):
        if key in changes:
            ops.require(type(changes[key]) is int and low <= changes[key] <= high, "unsafe resource limit")


def overlay(service, item, changes):
    """Translate a constrained Compose service overlay to the existing Engine spec."""
    validate_overlay(service, changes)
    env = environment(item)
    env.update({key: str(value) for key, value in changes.get("environment", {}).items()})
    for unit in ("OUTPUT_TOKENS", "TIMEOUT_MS"):
        default = int(env.get("WORKER_DEFAULT_" + unit, "0"))
        maximum = int(env.get("WORKER_MAX_" + unit, str(default)))
        ops.require(default <= maximum, "default exceeds maximum")
    item["Config"]["Env"] = [key + "=" + value for key, value in env.items()]
    for key, field in (("cpu_shares", "CpuShares"), ("mem_limit", "Memory")):
        if key in changes:
            item["HostConfig"][field] = changes[key]
    # Feed only validated primitive fields to Compose, in an empty project context.
    model = {"services": {service: dict(changes, image="nas-validation:local")}}
    rendered = json.loads(ops.docker("compose", "-p", "nas-validation",
                                     "-f", "-", "config", "--format", "json", data=ops.encode(model)))
    ops.require(list(rendered["services"]) == [service], "unexpected Compose graph")


def profiles(service):
    directory = ops.DATA / "profiles" / service
    result = {}
    for path in directory.glob("*.json"):
        data = json.loads(path.read_bytes())
        validate_overlay(service, data)
        ops.require(ops.digest(ops.encode(data)) == path.stem, "profile integrity error")
        result[path.stem] = data
    return result


def save_profile(service, data):
    validate_overlay(service, data)
    directory = ops.DATA / "profiles" / service
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw = ops.encode(data)
    target = directory / (ops.digest(raw) + ".json")
    temporary = directory / "candidate.tmp"
    with temporary.open("wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(target)


def repair_permissions(service):
    """Confined to immutable profiles and verified archives inside the private vault."""
    for path in [ops.DATA / "profiles" / service, *(ops.DATA / row["id"] for row in backups(service))]:
        if not path.exists():
            continue
        ops.require(path.lstat().st_uid == 0 and not path.is_symlink(), "unsafe directory")
        path.chmod(0o700)
        for file in path.iterdir():
            info = file.lstat()
            ops.require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1,
                        "unsafe vault entry")
            file.chmod(0o600)


def backups(service):
    result = []
    for folder in ops.DATA.iterdir():
        if re.fullmatch("[a-f0-9]{64}", folder.name) and (folder / "verified.json").is_file():
            report = json.loads((folder / "verified.json").read_bytes())
            if report["services"] == group(service):
                result.append({"id": folder.name, "created": int(folder.stat().st_mtime),
                               "files": len(report["archives"])})
    return sorted(result, key=lambda x: x["created"], reverse=True)


def restore(service, source_id, operation, launcher):
    """Verified, private recovery tree. Never extract into an existing live mount."""
    ops.require(any(row["id"] == source_id for row in backups(service)), "backup not found")
    folder = ops.DATA / source_id
    archives = json.loads((folder / "verified.json").read_bytes())["archives"]
    destination = ops.DATA / ("restore-" + operation)
    destination.mkdir(mode=0o700)
    for name, expected in archives.items():
        ops.require(re.fullmatch(r"[a-z0-9_-]+\.tar", name) and
                    launcher.digest(folder / name) == expected, "backup digest mismatch")
        root = destination / name[:-4]
        root.mkdir(mode=0o700)
        with tarfile.open(str(folder / name), "r:") as archive:
            for entry in archive:
                path = Path(entry.name)
                ops.require(path.parts and not path.is_absolute() and ".." not in path.parts and
                            (entry.isfile() or entry.isdir()), "unsupported restore entry")
                target = root / path
                if entry.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.extractfile(entry) as src, target.open("xb") as dst:
                        shutil.copyfileobj(src, dst)
                        dst.flush()
                        os.fsync(dst.fileno())
                # Retain owner and mode metadata separately, not privileged bits on restored files.
                with (destination / "metadata.jsonl").open("ab") as log:
                    log.write(ops.encode([name, entry.name, entry.uid, entry.gid, entry.mode]) + b"\n")
    (destination / "complete").touch()
